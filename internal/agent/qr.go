package agent

// Minimal ISO/IEC 18004 pure-Go QR Code SVG generator (Byte mode, EC Level L,
// versions 1–10, up to 271 bytes) so guest test pages and the web panel can
// display scannable subscription QR codes with zero external dependencies.

import (
	"errors"
	"fmt"
	"strings"
)

type qrVersionSpec struct {
	ver      int
	size     int
	ecPerBlk int
	grp1Blks int
	grp1Data int
	grp2Blks int
	grp2Data int
	align    []int
	remBits  int
}

var qrSpecs = []qrVersionSpec{
	{1, 21, 7, 1, 19, 0, 0, nil, 0},
	{2, 25, 10, 1, 34, 0, 0, []int{6, 18}, 7},
	{3, 29, 15, 1, 55, 0, 0, []int{6, 22}, 7},
	{4, 33, 20, 1, 80, 0, 0, []int{6, 26}, 7},
	{5, 37, 26, 1, 108, 0, 0, []int{6, 30}, 7},
	{6, 41, 18, 2, 68, 0, 0, []int{6, 34}, 7},
	{7, 45, 20, 2, 78, 0, 0, []int{6, 22, 38}, 0},
	{8, 49, 24, 2, 97, 0, 0, []int{6, 24, 42}, 0},
	{9, 53, 30, 2, 116, 0, 0, []int{6, 26, 46}, 0},
	{10, 57, 18, 2, 68, 2, 69, []int{6, 28, 50}, 0},
}

var (
	qrGFExp [512]byte
	qrGFLog [256]byte
)

func init() {
	x := 1
	for i := 0; i < 255; i++ {
		qrGFExp[i] = byte(x)
		qrGFLog[x] = byte(i)
		x <<= 1
		if x&0x100 != 0 {
			x ^= 0x11d
		}
	}
	for i := 255; i < 512; i++ {
		qrGFExp[i] = qrGFExp[i-255]
	}
}

func qrGFMul(a, b byte) byte {
	if a == 0 || b == 0 {
		return 0
	}
	return qrGFExp[int(qrGFLog[a])+int(qrGFLog[b])]
}

func qrRSRemainder(data []byte, ecLen int) []byte {
	gen := []byte{1}
	for i := 0; i < ecLen; i++ {
		next := make([]byte, len(gen)+1)
		factor := qrGFExp[i]
		for j := range gen {
			next[j] ^= gen[j]
			next[j+1] ^= qrGFMul(gen[j], factor)
		}
		gen = next
	}
	rem := make([]byte, ecLen)
	for _, b := range data {
		lead := b ^ rem[0]
		copy(rem, rem[1:])
		rem[ecLen-1] = 0
		if lead != 0 {
			for i := 0; i < ecLen; i++ {
				rem[i] ^= qrGFMul(gen[i+1], lead)
			}
		}
	}
	return rem
}

// GenerateQRSVG encodes text into an ISO/IEC 18004 QR Code rendered as a
// compact standalone SVG document.
func GenerateQRSVG(text string) (string, error) {
	raw := []byte(text)
	if len(raw) == 0 {
		return "", errors.New("QR content is empty")
	}
	var spec qrVersionSpec
	found := false
	for _, s := range qrSpecs {
		capBytes := s.grp1Blks*s.grp1Data + s.grp2Blks*s.grp2Data
		hdrBits := 4 + 8
		if s.ver >= 10 {
			hdrBits = 4 + 16
		}
		if hdrBits+len(raw)*8 <= capBytes*8 {
			spec = s
			found = true
			break
		}
	}
	if !found {
		return "", fmt.Errorf("QR payload too long (%d bytes, max 271)", len(raw))
	}

	totalData := spec.grp1Blks*spec.grp1Data + spec.grp2Blks*spec.grp2Data
	var bits []bool
	pushBits := func(val, count int) {
		for i := count - 1; i >= 0; i-- {
			bits = append(bits, (val&(1<<i)) != 0)
		}
	}
	// Byte mode (0100) + length + payload + terminator
	pushBits(0x4, 4)
	if spec.ver >= 10 {
		pushBits(len(raw), 16)
	} else {
		pushBits(len(raw), 8)
	}
	for _, b := range raw {
		pushBits(int(b), 8)
	}
	for i := 0; i < 4 && len(bits) < totalData*8; i++ {
		bits = append(bits, false)
	}
	for len(bits)%8 != 0 {
		bits = append(bits, false)
	}
	dataCW := make([]byte, 0, totalData)
	for i := 0; i < len(bits); i += 8 {
		var b byte
		for j := 0; j < 8; j++ {
			if bits[i+j] {
				b |= 1 << (7 - j)
			}
		}
		dataCW = append(dataCW, b)
	}
	padBytes := []byte{0xEC, 0x11}
	for i := 0; len(dataCW) < totalData; i++ {
		dataCW = append(dataCW, padBytes[i&1])
	}

	// Split into RS blocks & compute EC codewords.
	type block struct {
		data []byte
		ec   []byte
	}
	var blocks []block
	off := 0
	for i := 0; i < spec.grp1Blks; i++ {
		d := dataCW[off : off+spec.grp1Data]
		off += spec.grp1Data
		blocks = append(blocks, block{data: d, ec: qrRSRemainder(d, spec.ecPerBlk)})
	}
	for i := 0; i < spec.grp2Blks; i++ {
		d := dataCW[off : off+spec.grp2Data]
		off += spec.grp2Data
		blocks = append(blocks, block{data: d, ec: qrRSRemainder(d, spec.ecPerBlk)})
	}

	maxDataLen := spec.grp1Data
	if spec.grp2Data > maxDataLen {
		maxDataLen = spec.grp2Data
	}
	var stream []bool
	for i := 0; i < maxDataLen; i++ {
		for _, blk := range blocks {
			if i < len(blk.data) {
				for b := 7; b >= 0; b-- {
					stream = append(stream, (blk.data[i]&(1<<b)) != 0)
				}
			}
		}
	}
	for i := 0; i < spec.ecPerBlk; i++ {
		for _, blk := range blocks {
			for b := 7; b >= 0; b-- {
				stream = append(stream, (blk.ec[i]&(1<<b)) != 0)
			}
		}
	}
	for i := 0; i < spec.remBits; i++ {
		stream = append(stream, false)
	}

	n := spec.size
	mod := make([][]bool, n)
	fn := make([][]bool, n)
	for i := 0; i < n; i++ {
		mod[i] = make([]bool, n)
		fn[i] = make([]bool, n)
	}
	setFn := func(r, c int, dark bool) {
		if r >= 0 && r < n && c >= 0 && c < n {
			mod[r][c] = dark
			fn[r][c] = true
		}
	}
	// Finder patterns + 1-module white separator
	drawFinder := func(r0, c0 int) {
		for dr := -1; dr <= 7; dr++ {
			for dc := -1; dc <= 7; dc++ {
				r, c := r0+dr, c0+dc
				if r < 0 || r >= n || c < 0 || c >= n {
					continue
				}
				dark := false
				if dr >= 0 && dr <= 6 && dc >= 0 && dc <= 6 {
					if dr == 0 || dr == 6 || dc == 0 || dc == 6 || (dr >= 2 && dr <= 4 && dc >= 2 && dc <= 4) {
						dark = true
					}
				}
				setFn(r, c, dark)
			}
		}
	}
	drawFinder(0, 0)
	drawFinder(0, n-7)
	drawFinder(n-7, 0)

	// Alignment patterns
	for _, r0 := range spec.align {
		for _, c0 := range spec.align {
			if fn[r0][c0] {
				continue
			}
			for dr := -2; dr <= 2; dr++ {
				for dc := -2; dc <= 2; dc++ {
					dark := dr == -2 || dr == 2 || dc == -2 || dc == 2 || (dr == 0 && dc == 0)
					setFn(r0+dr, c0+dc, dark)
				}
			}
		}
	}

	// Timing patterns
	for i := 8; i < n-8; i++ {
		if !fn[6][i] {
			setFn(6, i, i%2 == 0)
		}
		if !fn[i][6] {
			setFn(i, 6, i%2 == 0)
		}
	}

	// Reserve format info + fixed dark module
	setFn(4*spec.ver+9, 8, true)
	for i := 0; i <= 8; i++ {
		if !fn[8][i] {
			setFn(8, i, false)
		}
		if !fn[i][8] {
			setFn(i, 8, false)
		}
	}
	for i := n - 8; i < n; i++ {
		if !fn[8][i] {
			setFn(8, i, false)
		}
		if i > n-8 && !fn[i][8] {
			setFn(i, 8, false)
		}
	}

	// Version info for versions >= 7 (18-bit BCH(18,6) with generator 0x1f25)
	if spec.ver >= 7 {
		v := spec.ver << 12
		for i := 17; i >= 12; i-- {
			if (v & (1 << i)) != 0 {
				v ^= 0x1f25 << (i - 12)
			}
		}
		vBits := (spec.ver << 12) | v
		for i := 0; i < 18; i++ {
			dark := (vBits & (1 << i)) != 0
			r := i / 3
			c := n - 11 + (i % 3)
			setFn(r, c, dark)
			setFn(c, r, dark)
		}
	}

	// Zig-zag data placement
	bitIdx := 0
	up := true
	for col := n - 1; col >= 1; col -= 2 {
		if col == 6 {
			col--
		}
		for step := 0; step < n; step++ {
			r := step
			if up {
				r = n - 1 - step
			}
			for dx := 0; dx < 2; dx++ {
				c := col - dx
				if !fn[r][c] {
					if bitIdx < len(stream) {
						mod[r][c] = stream[bitIdx]
						bitIdx++
					}
				}
			}
		}
		up = !up
	}

	// Evaluate all 8 standard masks and pick the lowest penalty.
	bestMask := 0
	bestScore := 1 << 30
	var bestGrid [][]bool
	for mask := 0; mask < 8; mask++ {
		g := make([][]bool, n)
		for r := 0; r < n; r++ {
			g[r] = make([]bool, n)
			for c := 0; c < n; c++ {
				v := mod[r][c]
				if !fn[r][c] && qrMaskBit(mask, r, c) {
					v = !v
				}
				g[r][c] = v
			}
		}
		qrWriteFormat(g, n, mask)
		score := qrPenalty(g, n)
		if score < bestScore {
			bestScore = score
			bestMask = mask
			bestGrid = g
		}
	}
	_ = bestMask

	const quiet = 4
	vb := n + quiet*2
	var path strings.Builder
	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if bestGrid[r][c] {
				fmt.Fprintf(&path, "M%d,%dh1v1h-1z", c+quiet, r+quiet)
			}
		}
	}
	return fmt.Sprintf(
		`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 %d %d" width="220" height="220" shape-rendering="crispEdges" role="img" aria-label="Subscription QR Code"><rect width="%d" height="%d" fill="#ffffff"/><path fill="#0f172a" d="%s"/></svg>`,
		vb, vb, vb, vb, path.String(),
	), nil
}

func qrMaskBit(mask, r, c int) bool {
	switch mask {
	case 0:
		return (r+c)%2 == 0
	case 1:
		return r%2 == 0
	case 2:
		return c%3 == 0
	case 3:
		return (r+c)%3 == 0
	case 4:
		return ((r/2)+(c/3))%2 == 0
	case 5:
		return ((r*c)%2)+((r*c)%3) == 0
	case 6:
		return (((r*c)%2)+((r*c)%3))%2 == 0
	default:
		return (((r+c)%2)+((r*c)%3))%2 == 0
	}
}

func qrWriteFormat(g [][]bool, n, mask int) {
	// EC Level L = 01 (1)
	data := (1 << 3) | mask
	rem := data << 10
	for i := 14; i >= 10; i-- {
		if (rem & (1 << i)) != 0 {
			rem ^= 0x537 << (i - 10)
		}
	}
	fmtBits := ((data << 10) | rem) ^ 0x5412

	// Copy 1 around top-left finder (bits 14..0)
	c1r := []int{8, 8, 8, 8, 8, 8, 8, 8, 7, 5, 4, 3, 2, 1, 0}
	c1c := []int{0, 1, 2, 3, 4, 5, 7, 8, 8, 8, 8, 8, 8, 8, 8}
	for i := 0; i < 15; i++ {
		dark := (fmtBits & (1 << (14 - i))) != 0
		g[c1r[i]][c1c[i]] = dark
	}
	// Copy 2 along bottom-left (bits 14..8) and top-right (bits 7..0)
	for i := 0; i < 7; i++ {
		g[n-1-i][8] = (fmtBits & (1 << (14 - i))) != 0
	}
	for i := 0; i < 8; i++ {
		g[8][n-8+i] = (fmtBits & (1 << (7 - i))) != 0
	}
}

func qrPenalty(g [][]bool, n int) int {
	score := 0
	// Rule 1: runs of 5+ same color in rows and columns
	for r := 0; r < n; r++ {
		run := 1
		for c := 1; c < n; c++ {
			if g[r][c] == g[r][c-1] {
				run++
				if run == 5 {
					score += 3
				} else if run > 5 {
					score++
				}
			} else {
				run = 1
			}
		}
	}
	for c := 0; c < n; c++ {
		run := 1
		for r := 1; r < n; r++ {
			if g[r][c] == g[r-1][c] {
				run++
				if run == 5 {
					score += 3
				} else if run > 5 {
					score++
				}
			} else {
				run = 1
			}
		}
	}
	// Rule 2: 2x2 blocks
	for r := 0; r < n-1; r++ {
		for c := 0; c < n-1; c++ {
			v := g[r][c]
			if g[r][c+1] == v && g[r+1][c] == v && g[r+1][c+1] == v {
				score += 3
			}
		}
	}
	// Rule 4: dark module balance
	dark := 0
	for r := 0; r < n; r++ {
		for c := 0; c < n; c++ {
			if g[r][c] {
				dark++
			}
		}
	}
	pct := (dark * 100) / (n * n)
	diff := pct - 50
	if diff < 0 {
		diff = -diff
	}
	score += (diff / 5) * 10
	return score
}
