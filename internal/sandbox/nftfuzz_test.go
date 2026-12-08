//go:build darwin || linux || windows

package sandbox

import (
	"fmt"
	"strings"
	"testing"
)

// Any rule bytes a guest commits must evaluate, and be read for the ports they
// publish, without a panic, a hang or a guest-sized allocation.
func FuzzNftEval(f *testing.F) {
	f.Add(cat(exPayload(1, 1, 16, 4), exCmp(1, 0, []byte{10, 0, 0, 1}), exVerdict(-1, "")))
	f.Add(cat(exMeta(1, 3), exBitwise(1, 1, []byte{0xff, 0, 0, 0}, []byte{0, 0, 0, 0}), exVerdict(-3, "c")))
	f.Add(exPayload(1, 1, 0, 0xffffffff))
	f.Fuzz(func(t *testing.T, exprs []byte) {
		c := &nftChain{name: "c", hooked: true, hooknum: 0}
		j := &nftChain{name: "j", rules: []*nftRule{{exprs: exprs}, {exprs: exprs}}}
		c.rules = []*nftRule{{exprs: exprs}, {exprs: exprs}}
		s := &nftState{tables: []*nftTable{{family: 2, name: "t", chains: []*nftChain{c, j}}}}
		pkt := &nftPkt{nfproto: 2, l4proto: 6, saddr: []byte{10, 0, 0, 2}, daddr: []byte{10, 0, 0, 1}, sport: 1234, dport: 80}
		s.evalHook(0, pkt)
		ruleDNAT(c.rules[0])
	})
}

// nftBatch is the netlink request iptables-nft sends to add a DNAT rule to
// host port port: a batch creating table nat, chain pre and the rule.
func nftBatch(t *testing.T, port int) []byte {
	const inet = 1
	rule := strings.Replace(dnatNativeHex, "060001001f90", fmt.Sprintf("06000100%04x", port), 1)
	nft := func(msg uint16, body []byte) []byte {
		return nlMsg(nfnlSubsysNftables<<8|msg, 0, 1, 0, body)
	}
	return cat(
		nlMsg(nfnlMsgBatchBegin, 0, 1, 0, nfgen(0)),
		nft(nftMsgNewTable, nfgen(inet, rtattr(nftaTableName, cstrb("nat")))),
		nft(nftMsgNewChain, nfgen(inet, rtattr(nftaChainTable, cstrb("nat")), rtattr(nftaChainName, cstrb("pre")))),
		nft(nftMsgNewRule, nfgen(inet, rtattr(nftaRuleTable, cstrb("nat")), rtattr(nftaRuleChain, cstrb("pre")),
			rtattr(nftaRuleExpressions, unhex(t, rule)))),
		nlMsg(nfnlMsgBatchEnd, 0, 1, 0, nfgen(0)),
	)
}

// Any netlink bytes a guest sends the nftables model must be answered without
// a panic, a hang or a guest-sized allocation.
func FuzzNftReplies(f *testing.F) {
	f.Add(nftBatch(&testing.T{}, 8080))
	f.Add(nlMsg(nfnlSubsysNftables<<8|nftMsgGetGen, 0, 1, 0, nfgen(0)))
	f.Fuzz(func(t *testing.T, req []byte) {
		g := &dguest{dfs: &dfs{}}
		g.nftReplies(req, 0, true)
		g.nftReplies(req, 1, true)
		g.nftReplies(req, 0, true)
		checkNlUsed(t, g.netState())
	})
}

// checkNlUsed fails unless the budget in use is what the models hold.
func checkNlUsed(t *testing.T, n *dnet) {
	t.Helper()
	want := 0
	for _, s := range n.nftns {
		for _, tb := range s.tables {
			want += tableCost(tb)
		}
	}
	for _, m := range n.nets {
		for _, l := range m.links {
			want += linkCost(l)
		}
		want += nlRouteCost * len(m.routes)
	}
	if n.nlUsed != want {
		t.Fatalf("netlink budget in use %d, models hold %d", n.nlUsed, want)
	}
}

// The rulesets stop growing at the run's budget, and deleting a table gives its
// bytes back.
func TestNftBudget(t *testing.T) {
	g := &dguest{dfs: &dfs{}}
	nft := func(msg uint16, body []byte) []byte {
		return nlMsg(nfnlSubsysNftables<<8|msg, nlmFAck, 1, 0, body)
	}
	errno := func(req []byte) int32 {
		out := g.nftReplies(req, 0, true)
		if len(out) != 1 || len(out[0].dgram) < nlmsgHdrLen+4 {
			t.Fatalf("want one ack, got %d replies", len(out))
		}
		return int32(le32(out[0].dgram[nlmsgHdrLen:]))
	}
	if e := errno(nft(nftMsgNewTable, nfgen(1, rtattr(nftaTableName, cstrb("t"))))); e != 0 {
		t.Fatalf("newtable: %d", e)
	}
	if e := errno(nft(nftMsgNewChain, nfgen(1, rtattr(nftaTableName, cstrb("t")), rtattr(nftaChainName, cstrb("c"))))); e != 0 {
		t.Fatalf("newchain: %d", e)
	}
	rule := nft(nftMsgNewRule, nfgen(1, rtattr(nftaRuleTable, cstrb("t")), rtattr(nftaRuleChain, cstrb("c")),
		rtattr(nftaRuleExpressions, make([]byte, 60000))))
	added := 0
	for ; added < 2*nlBudget/60000; added++ {
		if e := errno(rule); e != 0 {
			if e != -int32(lxENOMEM) {
				t.Fatalf("rule %d: errno %d, want ENOMEM", added, e)
			}
			break
		}
	}
	if added == 2*nlBudget/60000 || added < nlBudget/60064-1 {
		t.Fatalf("%d rules of 60000 bytes fit a %d-byte budget", added, nlBudget)
	}
	n := g.netState()
	checkNlUsed(t, n)
	if e := errno(nft(nftMsgDelTable, nfgen(1, rtattr(nftaTableName, cstrb("t"))))); e != 0 {
		t.Fatalf("deltable: %d", e)
	}
	if n.nlUsed != 0 {
		t.Fatalf("budget in use after deleting every table: %d", n.nlUsed)
	}
	if e := errno(nft(nftMsgNewTable, nfgen(1, rtattr(nftaTableName, cstrb(strings.Repeat("x", nftNameMax+1)))))); e != -int32(lxENAMETOOLONG) {
		t.Fatalf("table name past NFT_NAME_MAXLEN: errno %d", e)
	}
}

// The same for the routing-netlink model netavark and ip drive.
func FuzzNlReplies(f *testing.F) {
	f.Add(nlMsg(rtmGetlink, nlmFDump|1, 1, 0, make([]byte, 16)))
	f.Add(nlMsg(rtmNewlink, 1, 1, 0, append(make([]byte, 16), rtattr(iflaIfname, cstrb("br0"))...)))
	f.Fuzz(func(t *testing.T, req []byte) {
		g := &dguest{dfs: &dfs{}}
		g.nlReplies(req, 1, true)
		g.nlReplies(req, 2, true)
		g.nlReplies(req, 1, true)
		checkNlUsed(t, g.netState())
	})
}
