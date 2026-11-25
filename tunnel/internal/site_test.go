package internal

import (
	"bytes"
	"testing"
)

// 站点前缀必须是「透明的一层」：加了站点后 relay 剥掉，home 解出来的目标
// 必须和没加站点时逐字节一致。这条不成立就会出现「多站点一开，家里全挂」。
func TestEncodeSiteTargetRoundTrip(t *testing.T) {
	cases := []Target{
		{Host: "10.10.1.54", Port: 3389, Proto: ProtoTCP},
		{Host: "192.168.112.24", Port: 22, Proto: ProtoTCP},
		{Host: "nas.local", Port: 445, Proto: ProtoTCP},
		{Host: "10.10.1.255", Port: 9, Proto: ProtoUDP},
		{Host: "10.10.1.1", Port: 0, Proto: ProtoICMP},
	}
	for _, tc := range cases {
		inner, err := EncodeTargetProto(tc)
		if err != nil {
			t.Fatalf("%v 编码失败: %v", tc, err)
		}
		for _, site := range []string{"", "home", "office"} {
			wrapped, err := EncodeSiteTarget(site, inner)
			if err != nil {
				t.Fatalf("站点 %q 包装失败: %v", site, err)
			}
			gotSite, rest, err := SplitSiteTarget(wrapped)
			if err != nil {
				t.Fatalf("站点 %q 拆分失败: %v", site, err)
			}
			if gotSite != site {
				t.Fatalf("站点名不一致: 期望 %q 得到 %q", site, gotSite)
			}
			if !bytes.Equal(rest, inner) {
				t.Fatalf("站点 %q 剥出的内层目标与原目标不一致: %x vs %x", site, rest, inner)
			}
			back, err := DecodeTargetProto(rest)
			if err != nil {
				t.Fatalf("站点 %q 回解失败: %v", site, err)
			}
			if back != tc {
				t.Fatalf("站点 %q 回解不一致: 期望 %+v 得到 %+v", site, tc, back)
			}
		}
	}
}

func TestSplitSiteTargetRejectsBadPrefix(t *testing.T) {
	bad := [][]byte{
		nil,
		{addrSite},
		{addrSite, 0},
		{addrSite, 10, 'a', 'b'}, // 声称 10 字节，实际只给了 2
	}
	for _, b := range bad {
		if _, _, err := SplitSiteTarget(b); err != nil {
			continue
		}
		// nil 与「无前缀」等价，属于合法输入
		if len(b) == 0 {
			continue
		}
		t.Fatalf("畸形前缀应当报错: %x", b)
	}
}

func TestEncodeSiteTargetTooLong(t *testing.T) {
	long := make([]byte, 64)
	for i := range long {
		long[i] = 'a'
	}
	if _, err := EncodeSiteTarget(string(long), []byte{addrIPv4, 1, 2, 3, 4, 0, 22}); err == nil {
		t.Fatal("超过 63 字节的站点名应当报错")
	}
}
