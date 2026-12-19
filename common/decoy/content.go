package decoy

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"html"
	"io"
	"io/fs"
	"mime"
	"net/http"
	"os"
	"path"
	"strconv"
	"strings"
	"time"

	"golang.org/x/time/rate"
)

// Config controls the public cover site only, never authenticated proxy traffic.
type Config struct {
	Root              string `json:"Root,omitempty"`
	Title             string `json:"Title,omitempty"`
	MaxConnections    int    `json:"MaxConnections,omitempty"`
	RequestsPerSecond int    `json:"RequestsPerSecond,omitempty"`
	ServeTCP          *bool  `json:"ServeTCP,omitempty"`
}

func (c *Config) TCPEnabled() bool { return c == nil || c.ServeTCP == nil || *c.ServeTCP }

const (
	maxSiteFiles = 256
	maxFileBytes = 2 << 20
	maxSiteBytes = 16 << 20
)

type resource struct {
	body, compressed            []byte
	contentType, etag, gzipETag string
	modified                    time.Time
}

func makeResource(body []byte, contentType string, modified time.Time) *resource {
	r := &resource{body: body, contentType: contentType, modified: modified.UTC().Truncate(time.Second)}
	etag := func(data []byte) string { sum := sha256.Sum256(data); return `"` + hex.EncodeToString(sum[:16]) + `"` }
	r.etag = etag(body)
	if len(body) >= 1024 && (strings.HasPrefix(contentType, "text/") || strings.Contains(contentType, "json") || strings.Contains(contentType, "xml")) {
		var compressed bytes.Buffer
		writer, _ := gzip.NewWriterLevel(&compressed, gzip.BestSpeed)
		_, _ = writer.Write(body)
		_ = writer.Close()
		if compressed.Len()+128 < len(body) {
			r.compressed = compressed.Bytes()
			r.gzipETag = etag(r.compressed)
		}
	}
	return r
}

// HandlerWithConfig snapshots public assets at node creation. Requests never
// read arbitrary paths, list directories, execute files or dial another host.
func HandlerWithConfig(seed string, config *Config) (http.Handler, error) {
	if config == nil {
		config = &Config{}
	}
	if len(config.Title) > 256 || config.MaxConnections < 0 || config.MaxConnections > 4096 || config.RequestsPerSecond < 0 || config.RequestsPerSecond > 10000 {
		return nil, fmt.Errorf("invalid cover-site resource limits")
	}
	files, title, built, cacheControl := generatedResources(seed, config.Title)
	if config.Root != "" {
		var err error
		files, err = loadPublicFiles(config.Root)
		if err != nil {
			return nil, err
		}
		title = config.Title
		cacheControl = "public, max-age=300"
	}
	// Error responses are cached too: a request flood must not render pages.
	errorBodies := make(map[int][]byte, 3)
	for _, status := range []int{http.StatusNotFound, http.StatusMethodNotAllowed, http.StatusServiceUnavailable} {
		label := http.StatusText(status)
		errorBodies[status] = []byte(fmt.Sprintf(`<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><title>%s</title></head><body><h1>%s</h1><p>%s</p><p><a href="/">Home</a></p></body></html>`, label, label, html.EscapeString(title)))
	}
	writeError := func(w http.ResponseWriter, r *http.Request, status int) {
		body := errorBodies[status]
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("Cache-Control", "no-cache")
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.WriteHeader(status)
		if r.Method != http.MethodHead {
			_, _ = w.Write(body)
		}
	}
	requests := config.RequestsPerSecond
	if requests == 0 {
		requests = 128
	}
	limiter := rate.NewLimiter(rate.Limit(requests), 2*requests)
	active := make(chan struct{}, 64)
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !limiter.Allow() {
			w.Header().Set("Retry-After", "1")
			writeError(w, r, http.StatusServiceUnavailable)
			return
		}
		select {
		case active <- struct{}{}:
			defer func() { <-active }()
		default:
			w.Header().Set("Retry-After", "1")
			writeError(w, r, http.StatusServiceUnavailable)
			return
		}
		if r.Method != http.MethodGet && r.Method != http.MethodHead {
			w.Header().Set("Allow", "GET, HEAD")
			writeError(w, r, http.StatusMethodNotAllowed)
			return
		}
		item := files[r.URL.Path]
		if item == nil {
			writeError(w, r, http.StatusNotFound)
			return
		}
		body, etag := item.body, item.etag
		if item.compressed != nil {
			w.Header().Set("Vary", "Accept-Encoding")
			if r.Header.Get("Range") == "" && acceptsGzip(r.Header.Get("Accept-Encoding")) {
				body, etag = item.compressed, item.gzipETag
				w.Header().Set("Content-Encoding", "gzip")
			}
		}
		w.Header().Set("ETag", etag)
		w.Header().Set("Content-Type", item.contentType)
		w.Header().Set("Content-Length", strconv.Itoa(len(body)))
		w.Header().Set("Cache-Control", cacheControl)
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		if strings.Count(r.Header.Get("Range"), ",") > 15 {
			r = r.Clone(r.Context())
			r.Header.Del("Range")
		}
		modified := item.modified
		if modified.IsZero() {
			modified = built
		}
		http.ServeContent(w, r, "", modified, bytes.NewReader(body))
	}), nil
}

func acceptsGzip(value string) bool {
	wildcard := false
	for _, part := range strings.Split(value, ",") {
		parts := strings.Split(strings.TrimSpace(part), ";")
		q := 1.0
		for _, parameter := range parts[1:] {
			key, v, ok := strings.Cut(strings.TrimSpace(parameter), "=")
			if ok && strings.EqualFold(key, "q") {
				parsed, err := strconv.ParseFloat(v, 64)
				if err != nil || parsed < 0 || parsed > 1 {
					q = 0
				} else {
					q = parsed
				}
			}
		}
		if strings.EqualFold(parts[0], "gzip") {
			return q > 0
		}
		if parts[0] == "*" && q > 0 {
			wildcard = true
		}
	}
	return wildcard
}

var decoyParagraphs = []string{
	"The most useful notes begin with something small enough to try again. This entry keeps the assumptions beside the result, rather than treating a single good afternoon as a general rule.",
	"I start with what is already available, change one thing and keep a short record. It is easier to notice what matters when the comparison is simple and the conditions are written down.",
	"The details are worth revisiting after a few weeks. A method that still makes sense on an ordinary busy day is usually more useful than an impressive result that cannot be repeated.",
	"Most adjustments happen in small increments. Writing down the exact measurements before changing a setup saves hours when returning to the same project next season.",
	"Quiet observation tends to beat complicated tooling. Once a routine is stable, the remaining work is mostly paying attention to weather, wear and small drifts over time.",
	"A notebook works best when it stays plain. Keeping dates, material lots and short remarks in one place makes patterns obvious without needing extra software.",
	"First attempts rarely look finished, yet they usually reveal which constraints are real and which ones were only habits carried over from earlier work.",
	"When two approaches look similar on paper, testing them side by side under ordinary conditions settles the question faster than another evening of reading.",
	"Small maintenance tasks are easier when the tools stay within reach. Anything that takes ten minutes to set up tends to be postponed until something breaks.",
	"Consistency comes from reducing unnecessary choices. Standardizing a few dimensions and keeping spare parts labeled removes most of the friction.",
	"Looking back through last year's entries is a useful reminder of how quickly details fade. Even two sentences written the same evening are better than relying on memory.",
	"Good results usually depend on preparation done well ahead of time. By the time the main step begins, most of the outcome is already decided.",
	"It helps to note what did not work alongside what did. A brief warning about a dead end prevents repeating the same experiment six months later.",
	"Simple schedules survive interruptions better than ambitious ones. Leaving a buffer between steps keeps a busy week from undoing careful work.",
	"Local conditions always differ from textbook numbers. Treating published figures as a starting point and adjusting from direct readings produces steadier outcomes.",
	"Working in smaller batches makes mistakes cheap and easy to inspect. Once a process behaves predictably, scaling it up is straightforward.",
	"The best reference is often a physical sample kept on the shelf. Numbers describe a trend, while an example in hand shows the finish immediately.",
	"Every seasonal cycle brings a slightly different baseline. Comparing notes across two or three years separates genuine improvements from lucky timing.",
}

var decoyAboutBodies = []string{
	`<p>A small collection of practical observations, updated when there is something worth keeping.</p><p>No account is required to read these pages.</p>`,
	`<p>Static archive of workshop logs, measurements and short references maintained on a personal schedule.</p><p>Plain HTML and CSS, with no external scripts.</p>`,
	`<p>Independent notes kept for reference and shared in case they are useful to someone working through similar details.</p><p>Nothing here uses cookies or third-party analytics.</p>`,
	`<p>An informal record of small projects, seasonal checks and lessons worth remembering next year.</p><p>Pages are updated occasionally and remain publicly readable.</p>`,
	`<p>Collected entries from field tests and routine upkeep. Written plainly so the steps can be followed without extra tools.</p><p>All pages are served statically.</p>`,
	`<p>Short technical and craft notes compiled over several seasons. Corrections are folded in whenever a method improves.</p><p>No sign-in or subscription is needed.</p>`,
	`<p>A quiet reference index for recurring projects, material comparisons and maintenance checklists.</p><p>Built to load quickly in any browser.</p>`,
	`<p>Personal notebook published as lightweight static pages. Entries are added as new observations are verified.</p><p>No tracking, no popups and no external embeds.</p>`,
}

func renderCSS(p decoyProfile) string {
	switch p.layout {
	case 0:
		return fmt.Sprintf(`:root{color-scheme:light;--bg:%s;--fg:%s;--muted:%s;--line:%s;--link:%s;--accent:%s}body{margin:0;background:var(--bg);color:var(--fg);font:17px/1.75 %s}main{max-width:%s;margin:auto;padding:3rem 1.4rem}header{border-bottom:1px solid var(--line);padding-bottom:1rem;margin-bottom:2rem}header a{text-decoration:none;color:inherit}h1{font-size:2rem;line-height:1.25}p.subtitle,footer{color:var(--muted)}a{color:var(--link)}li{margin:1rem 0}article{margin:2rem 0}footer{border-top:1px solid var(--line);margin-top:3rem;padding-top:1rem;font-size:.85rem}nav a{margin-right:1rem}@media(max-width:540px){main{padding:1.5rem 1rem}h1{font-size:1.6rem}}`,
			p.palette.bg, p.palette.fg, p.palette.muted, p.palette.border, p.palette.link, p.accent, p.fontStack, p.maxWidth)
	case 1:
		return fmt.Sprintf(`*{box-sizing:border-box}body{margin:0;background:%s;color:%s;font:16px/1.7 %s}.shell{max-width:%s;margin:0 auto;padding:2.5rem 1.25rem}.top{display:flex;justify-content:space-between;align-items:baseline;border-bottom:2px solid %s;padding-bottom:.8rem;margin-bottom:2.2rem}.brand{font-weight:700;text-decoration:none;color:%s}.menu a{margin-left:1.1rem;text-decoration:none;color:%s}h1{font-size:1.9rem;margin:.2rem 0 .6rem}.lead,.foot{color:%s}.entries{list-style:none;padding:0;margin:1.8rem 0}.entries li{padding:.85rem 0;border-bottom:1px solid %s}.entries a,article a{color:%s}article p{margin:1.1rem 0}.foot{margin-top:3rem;font-size:.84rem}@media(max-width:560px){.top{flex-direction:column;gap:.5rem}.menu a{margin:0 1rem 0 0}}`,
			p.palette.bg, p.palette.fg, p.fontStack, p.maxWidth, p.accent, p.palette.fg, p.palette.link, p.palette.muted, p.palette.border, p.palette.link)
	case 2:
		return fmt.Sprintf(`body{margin:0;background:%s;color:%s;font:16.5px/1.72 %s}.wrap{max-width:%s;margin:2.5rem auto;padding:0 1.4rem 2.5rem;border-left:3px solid %s}header{margin-bottom:2rem}header .title{font-size:1.15rem;font-weight:600;color:%s;text-decoration:none}nav{margin-top:.45rem}nav a{margin-right:1rem;color:%s;font-size:.92rem}h1{font-size:1.85rem;line-height:1.3}.meta,footer{color:%s}.index{padding-left:1.2rem}.index li{margin:.9rem 0}a{color:%s}article{margin:1.8rem 0}footer{margin-top:2.8rem;padding-top:.9rem;border-top:1px dashed %s;font-size:.84rem}@media(max-width:540px){.wrap{margin:1.2rem auto;border-left-width:2px}}`,
			p.palette.bg, p.palette.fg, p.fontStack, p.maxWidth, p.accent, p.palette.fg, p.palette.muted, p.palette.muted, p.palette.link, p.palette.border)
	default:
		return fmt.Sprintf(`html{background:%s;color:%s}body{margin:0;font:16px/1.68 %s}main{max-width:%s;margin:0 auto;padding:2.2rem 1.3rem}header{padding-bottom:1rem;margin-bottom:1.8rem;border-bottom:1px solid %s}.site-name{font-weight:600;letter-spacing:.01em;text-decoration:none;color:%s}nav{margin-top:.5rem}nav a{color:%s;text-decoration:none;margin-right:1.2rem}nav a:hover{text-decoration:underline}h1{font-size:1.8rem;margin:0 0 .5rem}.tagline,footer{color:%s}.feed{display:flex;flex-direction:column;gap:.8rem;margin:1.6rem 0}.item{padding:.9rem 1rem;border:1px solid %s;border-radius:6px}.item a,p a{color:%s}article{margin:1.6rem 0}footer{margin-top:2.5rem;padding-top:1rem;border-top:1px solid %s;font-size:.83rem}`,
			p.palette.bg, p.palette.fg, p.fontStack, p.maxWidth, p.palette.border, p.accent, p.palette.link, p.palette.muted, p.palette.border, p.palette.link, p.palette.border)
	}
}

func renderFavicon(p decoyProfile) string {
	switch p.iconShape {
	case 0:
		return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="12" fill="%s"/><path d="M18 18h28v5H18zm0 12h22v5H18zm0 12h28v5H18z" fill="white"/></svg>`, p.accent)
	case 1:
		return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><circle cx="32" cy="32" r="30" fill="%s"/><circle cx="32" cy="32" r="14" fill="none" stroke="white" stroke-width="5"/></svg>`, p.accent)
	case 2:
		return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="10" fill="%s"/><polygon points="32,14 50,32 32,50 14,32" fill="white"/></svg>`, p.accent)
	case 3:
		return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="14" fill="%s"/><rect x="16" y="16" width="13" height="13" rx="2" fill="white"/><rect x="35" y="16" width="13" height="13" rx="2" fill="white"/><rect x="16" y="35" width="13" height="13" rx="2" fill="white"/><rect x="35" y="35" width="13" height="13" rx="2" fill="white" opacity="0.65"/></svg>`, p.accent)
	case 4:
		return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="16" fill="%s"/><path d="M18 42c6-14 22-14 28 0" fill="none" stroke="white" stroke-width="5" stroke-linecap="round"/><circle cx="32" cy="24" r="5" fill="white"/></svg>`, p.accent)
	default:
		return fmt.Sprintf(`<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 64 64"><rect width="64" height="64" rx="8" fill="%s"/><rect x="14" y="14" width="36" height="36" rx="4" fill="none" stroke="white" stroke-width="4.5"/><line x1="22" y1="32" x2="42" y2="32" stroke="white" stroke-width="4.5"/></svg>`, p.accent)
	}
}

func renderPage(p decoyProfile, title, heading, tagline, content, footer string) string {
	escTitle := html.EscapeString(title)
	escHeading := html.EscapeString(heading)
	escTagline := html.EscapeString(tagline)
	escFooter := html.EscapeString(footer)
	escHome := html.EscapeString(p.navHome)
	escAbout := html.EscapeString(p.navAbout)
	head := fmt.Sprintf(`<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1"><title>%s</title><link rel="icon" href="%s" type="image/svg+xml"><link rel="stylesheet" href="%s"></head>`, escTitle, p.iconPath, p.cssPath)
	switch p.layout {
	case 0:
		return fmt.Sprintf(`%s<body><main><header><a href="/">%s</a><nav><a href="/">%s</a><a href="/about">%s</a></nav></header><h1>%s</h1><p class="subtitle">%s</p>%s<footer>%s</footer></main></body></html>`,
			head, escTitle, escHome, escAbout, escHeading, escTagline, content, escFooter)
	case 1:
		return fmt.Sprintf(`%s<body><div class="shell"><header class="top"><a class="brand" href="/">%s</a><nav class="menu"><a href="/">%s</a><a href="/about">%s</a></nav></header><section><h1>%s</h1><p class="lead">%s</p>%s</section><footer class="foot">%s</footer></div></body></html>`,
			head, escTitle, escHome, escAbout, escHeading, escTagline, content, escFooter)
	case 2:
		return fmt.Sprintf(`%s<body><div class="wrap"><header><a class="title" href="/">%s</a><nav><a href="/">%s</a><a href="/about">%s</a></nav></header><main><h1>%s</h1><p class="meta">%s</p>%s</main><footer>%s</footer></div></body></html>`,
			head, escTitle, escHome, escAbout, escHeading, escTagline, content, escFooter)
	default:
		return fmt.Sprintf(`%s<body><main><header><a class="site-name" href="/">%s</a><nav><a href="/">%s</a><a href="/about">%s</a></nav></header><h1>%s</h1><p class="tagline">%s</p>%s<footer>%s</footer></main></body></html>`,
			head, escTitle, escHome, escAbout, escHeading, escTagline, content, escFooter)
	}
}

func generatedResources(seed, title string) (map[string]*resource, string, time.Time, string) {
	p := pickDecoy(seed)
	tpl := p.tpl
	if title == "" {
		title = tpl.title
	}
	footer := tpl.footer + " Updated " + p.built.Format("2 January 2006") + "."
	files := map[string]*resource{}
	add := func(url, body, kind string) { files[url] = makeResource([]byte(body), kind, p.built) }
	var list strings.Builder
	for i, section := range tpl.sections {
		url := "/posts/" + slugify(section)
		switch p.layout {
		case 3:
			fmt.Fprintf(&list, `<div class="item"><a href="%s">%s</a></div>`, url, html.EscapeString(section))
		default:
			fmt.Fprintf(&list, `<li><a href="%s">%s</a></li>`, url, html.EscapeString(section))
		}
		content := `<article><p>` + html.EscapeString(tpl.tagline) + `</p>`
		for j := 0; j < 2; j++ {
			idx := (p.proseOffset + i*3 + j*5) % len(decoyParagraphs)
			content += `<p>` + decoyParagraphs[idx] + `</p>`
		}
		content += `</article><p><a href="/">All ` + strings.ToLower(html.EscapeString(p.navHome)) + `</a></p>`
		add(url, renderPage(p, title, section, p.built.Format("2 January 2006"), content, footer), "text/html; charset=utf-8")
	}
	var indexContent string
	switch p.layout {
	case 1:
		indexContent = `<ul class="entries">` + list.String() + `</ul>`
	case 2:
		indexContent = `<ol class="index">` + list.String() + `</ol>`
	case 3:
		indexContent = `<section class="feed">` + list.String() + `</section>`
	default:
		indexContent = `<ul>` + list.String() + `</ul>`
	}
	add("/", renderPage(p, title, title, tpl.tagline, indexContent, footer), "text/html; charset=utf-8")
	add("/about", renderPage(p, title, p.navAbout, tpl.tagline, decoyAboutBodies[p.aboutIdx], footer), "text/html; charset=utf-8")
	files["/about/"] = files["/about"]
	add(p.cssPath, renderCSS(p), "text/css; charset=utf-8")
	add("/robots.txt", "User-agent: *\nDisallow:\n", "text/plain; charset=utf-8")
	add(p.iconPath, renderFavicon(p), "image/svg+xml")
	return files, title, p.built, p.cacheControl
}

func publicFile(name string) bool {
	for _, part := range strings.Split(name, "/") {
		if strings.HasPrefix(part, ".") {
			return false
		}
	}
	base := strings.ToLower(path.Base(name))
	switch base {
	case "config.json", "credentials.json", "package.json", "package-lock.json", "composer.json", "composer.lock":
		return false
	}
	if path.Ext(base) == ".txt" {
		return base == "robots.txt" || base == "security.txt" || base == "humans.txt" || base == "ads.txt"
	}
	switch strings.ToLower(path.Ext(name)) {
	case ".html", ".htm", ".css", ".js", ".mjs", ".svg", ".ico", ".png", ".jpg", ".jpeg", ".webp", ".avif", ".gif", ".woff", ".woff2", ".xml":
		return true
	}
	return false
}

func loadPublicFiles(directory string) (map[string]*resource, error) {
	root, err := os.OpenRoot(directory)
	if err != nil {
		return nil, fmt.Errorf("open cover-site root: %w", err)
	}
	defer root.Close()
	files := map[string]*resource{}
	total := int64(0)
	visited := 0
	err = fs.WalkDir(root.FS(), ".", func(name string, entry fs.DirEntry, walkErr error) error {
		if walkErr != nil {
			return walkErr
		}
		visited++
		if visited > 4096 {
			return fmt.Errorf("cover-site directory contains too many entries")
		}
		if name == "." {
			return nil
		}
		if entry.Type()&fs.ModeSymlink != 0 {
			return nil
		}
		if entry.IsDir() {
			if strings.HasPrefix(entry.Name(), ".") {
				return fs.SkipDir
			}
			return nil
		}
		if !publicFile(name) {
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if !info.Mode().IsRegular() {
			return nil
		}
		if len(files) >= maxSiteFiles || info.Size() > maxFileBytes {
			return fmt.Errorf("cover-site public assets exceed file limits")
		}
		f, err := root.Open(name)
		if err != nil {
			return err
		}
		data, err := io.ReadAll(io.LimitReader(f, maxFileBytes+1))
		_ = f.Close()
		if err != nil {
			return err
		}
		total += int64(len(data))
		if len(data) > maxFileBytes || total > maxSiteBytes {
			return fmt.Errorf("cover-site public assets exceed memory budget")
		}
		kind := mime.TypeByExtension(path.Ext(name))
		if kind == "" {
			kind = "application/octet-stream"
		}
		files["/"+name] = makeResource(data, kind, info.ModTime())
		return nil
	})
	if err != nil {
		return nil, fmt.Errorf("load cover-site public files: %w", err)
	}
	for name, item := range files {
		if strings.HasSuffix(name, "/index.html") {
			files[strings.TrimSuffix(name, "index.html")] = item
		}
	}
	if files["/"] == nil {
		return nil, fmt.Errorf("cover-site root requires index.html")
	}
	return files, nil
}
