package pki

import (
	"bytes"
	"crypto/sha256"
	"crypto/x509"
	"errors"
	"slices"
)

// PathEntry contains only public material. Source describes where we found it,
// not whether the application or operating system trusts it.
type PathEntry struct {
	Certificate *x509.Certificate
	Source      string
}

// CertificatePath is ordered from the selected certificate towards the root.
// Complete describes a sequence of verified signatures ending in a self-signed
// CA. It does not imply trust, time validity, policy or revocation checks.
type CertificatePath struct {
	Entries  []PathEntry
	Complete bool
	Problem  string
}

func (p CertificatePath) PEM() []byte {
	var out []byte
	for _, e := range p.Entries {
		out = append(out, CertificatePEM(e.Certificate.Raw)...)
	}
	return out
}

type issuerPool struct {
	bySubject map[string][]PathEntry
	seen      map[[32]byte]bool
}

func newIssuerPool() *issuerPool {
	return &issuerPool{make(map[string][]PathEntry), make(map[[32]byte]bool)}
}

func (p *issuerPool) add(c *x509.Certificate, source string) {
	if c == nil || !c.IsCA {
		return
	}
	sum := sha256.Sum256(c.Raw)
	if p.seen[sum] {
		return
	}
	p.seen[sum] = true
	name := string(c.RawSubject)
	p.bySubject[name] = append(p.bySubject[name], PathEntry{c, source})
}

func (p *issuerPool) addDER(der []byte, source string) {
	if c, err := x509.ParseCertificate(der); err == nil {
		p.add(c, source)
	}
}

func (p *issuerPool) addAuthority(a Authority) {
	p.addDER(a.CertificateDER, "Рабочая область")
	for _, der := range a.ChainDER {
		p.addDER(der, "Цепочка УЦ")
	}
}

func (p *issuerPool) addStore(s *Store) {
	p.addAuthority(s.data.Authority)
	for _, item := range s.data.Certificates {
		p.addDER(item.DER, "Журнал")
	}
	for _, der := range s.data.FileIssuers {
		p.addDER(der, "Из PEM или PFX")
	}
	for _, item := range OfficialCatalog() {
		p.addDER(item.DER, item.Edition)
	}
}

func (w *Workspace) issuers(p *issuerPool) error {
	public, err := w.PublicAuthorities()
	if err != nil {
		return err
	}
	for _, a := range public {
		p.add(a.Certificate, "Импортированные УЦ")
	}
	p.addStore(w.Active())
	for _, id := range w.ids {
		if id != w.active {
			p.addAuthority(w.stores[id].Authority())
		}
	}
	return nil
}

// CertificatePath performs no network access. A certificate returned during
// an earlier CRL lookup must pass the same checks as a local candidate.
func (w *Workspace) CertificatePath(leaf *x509.Certificate, bundle []*x509.Certificate, crlIssuer []byte) (CertificatePath, error) {
	if leaf == nil {
		return CertificatePath{}, errors.New("выберите сертификат X.509")
	}
	p := newIssuerPool()
	for _, c := range bundle {
		p.add(c, "Из файла")
	}
	if err := w.issuers(p); err != nil {
		return CertificatePath{}, err
	}
	p.addDER(crlIssuer, "Проверка CRL")
	return p.path(leaf), nil
}

// Search alternative issuers with the same name before returning a partial
// path. Bound signature work and never follow cycles in untrusted bundles.
func (p *issuerPool) path(leaf *x509.Certificate) CertificatePath {
	first := []PathEntry{{Certificate: leaf}}
	for _, e := range p.bySubject[string(leaf.RawSubject)] {
		if leaf.Equal(e.Certificate) {
			first[0].Source = e.Source
			break
		}
	}
	queue := [][]PathEntry{first}
	visited := map[[32]byte]bool{sha256.Sum256(leaf.Raw): true}
	var best CertificatePath
	checks := 0
	for len(queue) > 0 {
		steps := queue[0]
		queue = queue[1:]
		child := steps[len(steps)-1].Certificate
		if bytes.Equal(child.RawIssuer, child.RawSubject) && matchesIssuer(child, child) {
			return CertificatePath{Entries: steps, Complete: true}
		}
		parents := p.bySubject[string(child.RawIssuer)]
		problem := "Сертификат издателя не найден"
		if len(parents) > 0 || bytes.Equal(child.RawIssuer, child.RawSubject) {
			problem = "Не удалось подтвердить подпись или полномочия издателя"
		}
		if len(steps) >= 12 {
			problem = "Достигнут предел длины цепочки"
		}
		if len(steps) > len(best.Entries) {
			best = CertificatePath{Entries: steps, Problem: problem}
		}
		if len(steps) >= 12 {
			continue
		}
		for _, e := range parents {
			checks++
			if checks > 128 {
				best.Problem = "Слишком много возможных издателей"
				return best
			}
			id := sha256.Sum256(e.Certificate.Raw)
			if visited[id] || !matchesIssuer(child, e.Certificate) {
				continue
			}
			visited[id] = true
			queue = append(queue, append(slices.Clone(steps), e))
		}
	}
	return best
}
