// Package goast implements tier-1 detection: high-fidelity analysis of Go
// source using the standard library go/ast. It resolves imports to their full
// paths so a renamed import (e.g. `import foo "crypto/md5"`) is still caught,
// and inspects call arguments for value-dependent rules such as RSA key size.
package goast

import (
	"go/ast"
	"go/constant"
	"go/parser"
	"go/token"
	"go/types"
	"strconv"
	"strings"

	"github.com/Smiduweorc/Cephalote/internal/finding"
	"github.com/Smiduweorc/Cephalote/internal/rules"
)

// weakFuncs maps an import path to the functions within it that are inherently
// weak, and the rule each triggers.
var weakFuncs = map[string]map[string]string{
	"crypto/md5":  {"New": rules.MD5, "Sum": rules.MD5},
	"crypto/sha1": {"New": rules.SHA1, "Sum": rules.SHA1},
	"crypto/des": {
		"NewCipher":          rules.DES,
		"NewTripleDESCipher": rules.TripleDES,
	},
	"crypto/rc4":                   {"NewCipher": rules.RC4},
	"golang.org/x/crypto/md4":      {"New": rules.MD4, "Sum": rules.MD4},
	"golang.org/x/crypto/blowfish": {"NewCipher": rules.Blowfish, "NewSaltedCipher": rules.Blowfish},
}

// weakRandPaths are non-cryptographic PRNG packages; any call into them in a
// codebase that also touches crypto is suspicious. We flag all calls and let
// users filter by severity.
var weakRandPaths = map[string]bool{
	"math/rand":    true,
	"math/rand/v2": true,
}

// weakTLSVersions are crypto/tls version constants that are deprecated.
var weakTLSVersions = map[string]bool{
	"VersionSSL30": true,
	"VersionTLS10": true,
	"VersionTLS11": true,
}

// pkgFunc identifies a function by its import path and name.
type pkgFunc struct{ path, fn string }

// keyArg maps a key/MAC-consuming constructor to the argument index holding its
// secret. A literal at that position is a hardcoded key.
var keyArg = map[pkgFunc]int{
	{"crypto/aes", "NewCipher"}:                         0,
	{"crypto/des", "NewCipher"}:                         0,
	{"crypto/des", "NewTripleDESCipher"}:                0,
	{"crypto/rc4", "NewCipher"}:                         0,
	{"golang.org/x/crypto/blowfish", "NewCipher"}:       0,
	{"golang.org/x/crypto/blowfish", "NewSaltedCipher"}: 0,
	{"crypto/hmac", "New"}:                              1,
}

// ivConstructors are crypto/cipher mode constructors whose 2nd argument is the
// IV/nonce. A literal or inline zero buffer there is a static IV.
var ivConstructors = map[string]bool{
	"NewCBCEncrypter": true,
	"NewCBCDecrypter": true,
	"NewCTR":          true,
	"NewOFB":          true,
	"NewCFBEncrypter": true,
	"NewCFBDecrypter": true,
}

// Analyze parses Go source and returns high-confidence findings. A parse error
// is returned to the caller; partial ASTs are still walked when the parser
// recovers.
func Analyze(path string, src []byte) ([]finding.Finding, error) {
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, path, src, parser.ParseComments|parser.SkipObjectResolution)
	if file == nil {
		return nil, err
	}

	lines := splitLines(src)
	imports := importMap(file)
	consts := constValues(fset, file)

	var out []finding.Finding
	emit := func(ruleID string, pos token.Pos) {
		p := fset.Position(pos)
		out = append(out, mkFinding(ruleID, path, p, lines))
	}

	ast.Inspect(file, func(n ast.Node) bool {
		call, ok := n.(*ast.CallExpr)
		if !ok {
			return true
		}
		sel, ok := call.Fun.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkgIdent, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		pkgPath := imports[pkgIdent.Name]
		if pkgPath == "" {
			return true
		}
		fn := sel.Sel.Name

		// A single call can trip more than one rule (e.g. des.NewCipher with a
		// literal key is both a weak cipher and a hardcoded key), so these are
		// independent checks with no early return.

		// Inherently weak constructors/hashes.
		if fns, ok := weakFuncs[pkgPath]; ok {
			if ruleID, ok := fns[fn]; ok {
				emit(ruleID, call.Pos())
			}
		}

		// Value-dependent: RSA key size.
		if pkgPath == "crypto/rsa" && (fn == "GenerateKey" || fn == "GenerateMultiPrimeKey") {
			// GenerateMultiPrimeKey takes (random, nprimes, bits).
			idx := 1
			if fn == "GenerateMultiPrimeKey" {
				idx = 2
			}
			if bits, ok := rsaKeyBits(call, idx, consts); ok && bits < 2048 {
				emit(rules.RSASmall, call.Pos())
			}
		}

		// Insecure randomness.
		if weakRandPaths[pkgPath] {
			emit(rules.WeakRand, call.Pos())
		}

		// Hardcoded key/MAC secret built from a source literal.
		if idx, ok := keyArg[pkgFunc{pkgPath, fn}]; ok {
			if idx < len(call.Args) && isByteSliceLiteral(call.Args[idx]) {
				emit(rules.HardcodedKey, call.Args[idx].Pos())
			}
		}

		// Static or zero IV/nonce passed inline to a cipher-mode constructor.
		if pkgPath == "crypto/cipher" && ivConstructors[fn] && len(call.Args) >= 2 {
			iv := call.Args[1]
			if isByteSliceLiteral(iv) || isInlineMakeByteSlice(iv) {
				emit(rules.StaticIV, iv.Pos())
			}
		}
		return true
	})

	// Deprecated TLS versions referenced as values, e.g.
	// `tls.Config{MinVersion: tls.VersionTLS10}`.
	ast.Inspect(file, func(n ast.Node) bool {
		sel, ok := n.(*ast.SelectorExpr)
		if !ok {
			return true
		}
		pkgIdent, ok := sel.X.(*ast.Ident)
		if !ok {
			return true
		}
		if imports[pkgIdent.Name] == "crypto/tls" && weakTLSVersions[sel.Sel.Name] {
			p := fset.Position(sel.Pos())
			out = append(out, mkFinding(rules.WeakTLS, path, p, lines))
		}
		return true
	})

	return out, err
}

// importMap returns local-name -> import-path for a file. The local name is
// the explicit alias when present, otherwise the name the package is declared
// with, which importName derives from the path.
func importMap(file *ast.File) map[string]string {
	m := make(map[string]string)
	for _, imp := range file.Imports {
		p, err := strconv.Unquote(imp.Path.Value)
		if err != nil {
			continue
		}
		name := importName(p)
		if imp.Name != nil {
			if imp.Name.Name == "_" || imp.Name.Name == "." {
				continue
			}
			name = imp.Name.Name
		}
		m[name] = p
	}
	return m
}

// importName guesses the package name an unaliased import binds. The final
// path segment is right for most packages, but not for a major-version suffix:
// `math/rand/v2` declares `package rand`, so the name is the segment before
// the `/vN`. A gopkg.in-style `yaml.v3` drops its `.vN` the same way.
func importName(path string) string {
	segs := strings.Split(path, "/")
	name := segs[len(segs)-1]
	if len(segs) > 1 && isMajorVersion(name) {
		name = segs[len(segs)-2]
	}
	if i := strings.LastIndex(name, "."); i > 0 && isMajorVersion(name[i+1:]) {
		name = name[:i]
	}
	return name
}

// isMajorVersion reports whether s looks like a module major-version
// suffix: "v" followed by one or more digits.
func isMajorVersion(s string) bool {
	if len(s) < 2 || s[0] != 'v' {
		return false
	}
	for _, r := range s[1:] {
		if r < '0' || r > '9' {
			return false
		}
	}
	return true
}

// constValues type-checks the file on its own and returns the constant value
// of every expression that has one, so `rsa.GenerateKey(r, keySize)` with
// `const keySize = 1024`, or `512*2`, resolves to the size it really asks for.
// Scoping, shadowing and iota come from go/types rather than a guess.
//
// Imports are not resolved: every package is stood in for by an empty one, and
// the type errors that follow are expected and ignored. That only costs the
// constants defined in other packages, which a single file cannot see anyway.
//
// A file nested past maxBracketDepth resolves nothing; literal sizes are still
// read by rsaKeyBits.
func constValues(fset *token.FileSet, file *ast.File) map[ast.Expr]constant.Value {
	if bracketDepth(file) > maxBracketDepth {
		return nil
	}
	info := &types.Info{Types: make(map[ast.Expr]types.TypeAndValue)}
	conf := types.Config{
		Importer: emptyImporter{},
		Error:    func(error) {},
	}
	_, _ = conf.Check(file.Name.Name, fset, []*ast.File{file}, info)

	out := make(map[ast.Expr]constant.Value)
	for e, tv := range info.Types {
		if tv.Value != nil {
			out[e] = tv.Value
		}
	}
	return out
}

// maxBracketDepth is the deepest nesting of array types and index expressions
// that is type-checked. On malformed input go/types can double its work with
// each level, so a 90-byte file takes seconds at 20. Real code rarely passes 3.
const maxBracketDepth = 10

// bracketDepth returns the deepest nesting of array types and index
// expressions in file.
func bracketDepth(file *ast.File) int {
	var open []bool // for each enclosing node, whether it is a bracket
	depth, deepest := 0, 0
	ast.Inspect(file, func(n ast.Node) bool {
		if n == nil {
			last := len(open) - 1
			if open[last] {
				depth--
			}
			open = open[:last]
			return true
		}
		bracket := false
		switch n.(type) {
		case *ast.ArrayType, *ast.IndexExpr, *ast.IndexListExpr:
			bracket = true
			depth++
			deepest = max(deepest, depth)
		}
		open = append(open, bracket)
		return true
	})
	return deepest
}

// emptyImporter satisfies every import with an empty, complete package named
// as importName would bind it.
type emptyImporter struct{}

func (emptyImporter) Import(path string) (*types.Package, error) {
	pkg := types.NewPackage(path, importName(path))
	pkg.MarkComplete()
	return pkg, nil
}

// rsaKeyBits extracts the integer key-size argument from an rsa.GenerateKey
// call (argument idx). A literal, a named constant, or a constant
// expression all resolve; a size only known at run time is left alone rather
// than guessed at.
func rsaKeyBits(call *ast.CallExpr, idx int, consts map[ast.Expr]constant.Value) (int, bool) {
	if len(call.Args) <= idx {
		return 0, false
	}
	arg := call.Args[idx]
	if v, ok := consts[arg]; ok {
		if v = constant.ToInt(v); v.Kind() == constant.Int {
			if n, exact := constant.Int64Val(v); exact {
				return int(n), true
			}
		}
		return 0, false
	}
	// The type-checker records nothing for an argument it gave up on, so
	// keep the plain literal path as a floor.
	lit, ok := arg.(*ast.BasicLit)
	if !ok || lit.Kind != token.INT {
		return 0, false
	}
	n, err := strconv.ParseInt(lit.Value, 0, 64)
	if err != nil {
		return 0, false
	}
	return int(n), true
}

func mkFinding(ruleID, path string, p token.Position, lines []string) finding.Finding {
	r := rules.MustGet(ruleID)
	f := finding.Finding{
		RuleID:      r.ID,
		Title:       r.Title,
		Description: r.Description,
		Severity:    r.Severity,
		Confidence:  finding.High,
		Remediation: r.Remediation,
		File:        path,
		Line:        p.Line,
		Column:      p.Column,
	}
	if p.Line >= 1 && p.Line <= len(lines) {
		f.Snippet = strings.TrimSpace(lines[p.Line-1])
	}
	return f
}

// isByteSliceLiteral reports whether e is a compile-time-constant secret: a
// string literal, []byte("..."), or []byte{...}.
func isByteSliceLiteral(e ast.Expr) bool {
	switch v := e.(type) {
	case *ast.BasicLit:
		return v.Kind == token.STRING
	case *ast.CompositeLit:
		return isByteSliceType(v.Type)
	case *ast.CallExpr:
		// Conversion such as []byte("secret") or []byte(`secret`).
		if isByteSliceType(v.Fun) && len(v.Args) == 1 {
			if lit, ok := v.Args[0].(*ast.BasicLit); ok {
				return lit.Kind == token.STRING
			}
		}
	}
	return false
}

// isInlineMakeByteSlice reports whether e is an inline make([]byte, ...): an
// IV/nonce buffer that is never randomized (all zeros).
func isInlineMakeByteSlice(e ast.Expr) bool {
	call, ok := e.(*ast.CallExpr)
	if !ok {
		return false
	}
	id, ok := call.Fun.(*ast.Ident)
	if !ok || id.Name != "make" || len(call.Args) < 1 {
		return false
	}
	return isByteSliceType(call.Args[0])
}

// isByteSliceType reports whether e is the type expression []byte (a slice, not
// a fixed-size array).
func isByteSliceType(e ast.Expr) bool {
	at, ok := e.(*ast.ArrayType)
	if !ok || at.Len != nil {
		return false
	}
	id, ok := at.Elt.(*ast.Ident)
	return ok && id.Name == "byte"
}

func splitLines(src []byte) []string {
	return strings.Split(string(src), "\n")
}
