package server

import (
	"net/http"
	"net/url"
	"strconv"
)

type pageLink struct {
	URL, Text string
	Current   bool
}
type pagination struct {
	Start, End, Total, Number, Pages int
	Links, Sizes                     []pageLink
	Review                           bool
}

// Copy only navigation state. Never reflect other form or identity parameters.
func pageParams(r *http.Request) url.Values {
	q := r.URL.Query()
	clean := url.Values{}
	for _, id := range []string{"requests", "issued", "profiles", "nodes", "clients", "orders", "rules"} {
		for _, param := range []string{id, id + "_size"} {
			if n, e := strconv.Atoi(q.Get(param)); e == nil && n > 0 {
				clean.Set(param, strconv.Itoa(n))
			}
		}
	}
	return clean
}

func paginate[T any](r *http.Request, id string, items []T) ([]T, pagination) {
	q := pageParams(r)
	size, _ := strconv.Atoi(q.Get(id + "_size"))
	if size != 5 && size != 25 && size != 50 {
		size = 10
	}
	n, _ := strconv.Atoi(q.Get(id))
	count := max(1, (len(items)+size-1)/size)
	n = max(1, min(n, count))
	first := (n - 1) * size
	end := min(first+size, len(items))
	p := pagination{Start: min(len(items), first+1), End: end, Total: len(items), Number: n, Pages: count, Review: r.Method == "POST"}
	link := func(num, limit int, label string, current bool) pageLink {
		q.Set(id, strconv.Itoa(num))
		q.Set(id+"_size", strconv.Itoa(limit))
		return pageLink{"?" + q.Encode() + "#" + id, label, current}
	}
	if n > 1 {
		if n > 3 {
			p.Links = append(p.Links, link(1, size, "Первая", false))
		}
		p.Links = append(p.Links, link(n-1, size, "Назад", false))
	}
	for i := max(1, n-2); i <= min(n+2, count); i++ {
		p.Links = append(p.Links, link(i, size, strconv.Itoa(i), i == n))
	}
	if n < count {
		p.Links = append(p.Links, link(n+1, size, "Вперёд", false))
		if n+2 < count {
			p.Links = append(p.Links, link(count, size, "Последняя", false))
		}
	}
	for _, v := range []int{5, 10, 25, 50} {
		p.Sizes = append(p.Sizes, link(first/v+1, v, strconv.Itoa(v), v == size))
	}
	return items[first:end], p
}
