import { useState } from "react";

const CSS = `
@import url('https://fonts.googleapis.com/css2?family=Inter:wght@300;400;500;600;700&family=JetBrains+Mono:wght@400;500&display=swap');
*,*::before,*::after{box-sizing:border-box;margin:0;padding:0}
:root{
  --bg:#0d1117;--bg2:#161b22;--bg3:#21262d;--bg4:#30363d;
  --border:#30363d;--border2:#484f58;
  --blue:#58a6ff;--green:#3fb950;--orange:#d29922;--red:#f85149;--purple:#bc8cff;
  --text:#e6edf3;--text2:#8b949e;--text3:#484f58;
  --mono:'JetBrains Mono',monospace;--sans:'Inter',sans-serif;
}
body{background:var(--bg);color:var(--text);font-family:var(--sans);min-height:100vh}
::-webkit-scrollbar{width:4px}::-webkit-scrollbar-track{background:var(--bg2)}::-webkit-scrollbar-thumb{background:var(--border2);border-radius:4px}
@keyframes spin{to{transform:rotate(360deg)}}
@keyframes fadeIn{from{opacity:0;transform:translateY(6px)}to{opacity:1;transform:translateY(0)}}
@keyframes pulse{0%,100%{opacity:1}50%{opacity:.4}}
.fade{animation:fadeIn .3s ease both}
.fade2{animation:fadeIn .3s .06s ease both}
.fade3{animation:fadeIn .3s .12s ease both}
.fade4{animation:fadeIn .3s .18s ease both}
.fade5{animation:fadeIn .3s .24s ease both}
`;

function injectCSS() {
  if (document.getElementById("ni-css")) return;
  const s = document.createElement("style");
  s.id = "ni-css";
  s.textContent = CSS;
  document.head.appendChild(s);
}

async function get(url, opts = {}) {
  const r = await fetch(url, { signal: AbortSignal.timeout(9000), ...opts });
  if (!r.ok) throw new Error(`${r.status}`);
  return r.json();
}
async function sha256(str) {
  const buf = await crypto.subtle.digest("SHA-256", new TextEncoder().encode(str));
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

// ─── SCAN FONCTIONS ───────────────────────────────────────────────────────────

async function scanIP(ip) {
  const out = {};
  await Promise.allSettled([
    get(`https://ip-api.com/json/${ip}?fields=66846719`).then(r => { out.ipapi = r; }).catch(() => {}),
    get(`https://ipwho.is/${ip}`).then(r => { out.ipwho = r; }).catch(() => {}),
    get(`https://freeipapi.com/api/json/${ip}`).then(r => { out.freeip = r; }).catch(() => {}),
    get(`https://ipapi.co/${ip}/json/`).then(r => { out.ipapi_co = r; }).catch(() => {}),
    get(`https://internetdb.shodan.io/${ip}`).then(r => { out.shodan = r; }).catch(() => {}),
  ]);

  const g = out.ipapi?.status === "success" ? out.ipapi
          : out.ipwho?.success ? out.ipwho
          : out.freeip?.ip ? out.freeip
          : out.ipapi_co?.ip ? out.ipapi_co
          : (out.shodan?.ip_str || out.shodan?.ip) ? out.shodan
          : {};

  out.merged = {
    ip: g.query || g.ip || g.ipAddress || g.ip_str || ip,
    country: g.country || g.country_name,
    countryCode: g.countryCode || g.country_code,
    continent: g.continent,
    region: g.regionName || g.region,
    city: g.city,
    zip: g.zip || g.postal || g.postal_code,
    lat: g.lat || g.latitude,
    lon: g.lon || g.longitude,
    timezone: g.timezone || g.time_zone || g.time_zone?.id,
    isp: g.isp || g.org || g.connection?.org,
    org: g.org,
    asn: g.as || g.asn || g.connection?.asn || g.asn?.asn || g.asn?.name,
    mobile: g.mobile,
    proxy: g.proxy || g.security?.proxy,
    hosting: g.hosting || g.security?.hosting,
    tor: g.security?.tor,
    currency: g.currency?.code || g.currency,
    flag: g.countryCode ? `https://flagcdn.com/32x24/${(g.countryCode || g.country_code || "").toLowerCase()}.png` : null,
  };
  return out;
}

async function scanDomain(rawDomain) {
  const domain = rawDomain.replace(/^https?:\/\//, "").split("/")[0].trim();
  const out = { domain };
  const types = ["A","AAAA","MX","NS","TXT","CNAME","SOA"];
  out.dns = {};
  await Promise.allSettled(types.map(async t => {
    try {
      const r = await get(`https://cloudflare-dns.com/dns-query?name=${domain}&type=${t}`, { headers: { Accept: "application/dns-json" } });
      if (r.Answer?.length) out.dns[t] = r.Answer.map(a => a.data);
    } catch { }
  }));
  try {
    const certs = await get(`https://crt.sh/?q=%25.${domain}&output=json`);
    const subs = new Set();
    certs.forEach(c => String(c.name_value).split("\n").forEach(s => {
      const t = s.trim();
      if (t.includes(domain) && !t.startsWith("*")) subs.add(t);
    }));
    out.subdomains = [...subs].slice(0, 40);
    out.certs = certs.slice(0, 6).map(c => ({
      issuer: c.issuer_name?.match(/O=([^,]+)/)?.[1] || c.issuer_name,
      cn: c.common_name,
      from: c.not_before,
      to: c.not_after,
    }));
  } catch { out.subdomains = []; out.certs = []; }
  const ip = out.dns.A?.[0];
  if (ip) {
    try { out.serverGeo = await get(`https://ip-api.com/json/${ip}?fields=country,countryCode,city,regionName,isp,org,as,proxy,hosting`); } catch { }
    try { out.shodan = await get(`https://internetdb.shodan.io/${ip}`); } catch { }
  }
  try {
    const wb = await get(`https://archive.org/wayback/available?url=${domain}`);
    out.wayback = wb.archived_snapshots?.closest;
    const cdx = await get(`https://web.archive.org/cdx/search/cdx?url=${domain}&output=json&limit=6&fl=timestamp,statuscode,mimetype&collapse=timestamp:6`);
    out.snapshots = (cdx || []).slice(1);
  } catch { }
  try {
    const r = await fetch(`https://api.allorigins.win/get?url=${encodeURIComponent("https://" + domain)}`);
    const d = await r.json();
    const h = d.contents || "";
    out.page = {
      title: h.match(/<title[^>]*>([^<]{1,120})<\/title>/i)?.[1]?.trim(),
      desc: h.match(/name=["']description["'][^>]+content=["']([^"']{1,200})["']/i)?.[1]?.trim(),
      generator: h.match(/name=["']generator["'][^>]+content=["']([^"']+)["']/i)?.[1]?.trim(),
      size: Math.round(h.length / 1024),
    };
  } catch { }
  return out;
}

async function scanEmail(email) {
  const out = { email };
  out.valid = /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
  const domain = email.split("@")[1] || "";
  out.domain = domain;
  const providers = {
    "gmail.com":"Google Gmail","googlemail.com":"Google Gmail",
    "yahoo.com":"Yahoo Mail","yahoo.fr":"Yahoo Mail",
    "hotmail.com":"Microsoft Hotmail","outlook.com":"Microsoft Outlook","live.com":"Microsoft Live",
    "protonmail.com":"ProtonMail (chiffré)","proton.me":"ProtonMail (chiffré)",
    "tutanota.com":"Tutanota (chiffré)","icloud.com":"Apple iCloud",
    "free.fr":"Free (FR)","orange.fr":"Orange (FR)","sfr.fr":"SFR (FR)",
    "laposte.net":"La Poste (FR)","wanadoo.fr":"Wanadoo/Orange (FR)",
  };
  out.provider = providers[domain] || "Domaine personnalisé / entreprise";
  try {
    const hash = await sha256(email.trim().toLowerCase());
    out.hash = hash;
    const gj = await get(`https://www.gravatar.com/${hash}.json`);
    out.gravatar = gj.entry?.[0];
  } catch { }
  await Promise.allSettled([
    get(`https://cloudflare-dns.com/dns-query?name=${domain}&type=MX`, { headers: { Accept: "application/dns-json" } })
      .then(r => { out.mx = r.Answer?.map(a => a.data) || []; }).catch(() => {}),
    get(`https://cloudflare-dns.com/dns-query?name=${domain}&type=TXT`, { headers: { Accept: "application/dns-json" } })
      .then(r => {
        const txts = r.Answer?.map(a => a.data.replace(/"/g, "")) || [];
        out.spf = txts.filter(t => t.includes("v=spf"));
        out.dkim = txts.filter(t => t.includes("v=DKIM"));
      }).catch(() => {}),
    get(`https://cloudflare-dns.com/dns-query?name=_dmarc.${domain}&type=TXT`, { headers: { Accept: "application/dns-json" } })
      .then(r => { out.dmarc = r.Answer?.map(a => a.data.replace(/"/g, "")).filter(t => t.includes("v=DMARC")) || []; }).catch(() => {}),
  ]);
  return out;
}

// ─── Scan YouTube channel par username ───────────────────────────────────────
async function scanYouTube(username) {
  const out = { found: false };
  try {
    // Essai via l'API publique YouTube Data (sans clé, via scrape allorigins)
    const url = `https://www.youtube.com/@${username}`;
    const r = await fetch(`https://api.allorigins.win/get?url=${encodeURIComponent(url)}`);
    const d = await r.json();
    const h = d.contents || "";
    if (h.includes("channelId") || h.includes("subscriberCountText")) {
      out.found = true;
      out.url = url;
      out.name = h.match(/"title":"([^"]{1,80})"/)?.[1]?.trim();
      out.description = h.match(/"description":"([^"]{1,300})"/)?.[1]?.trim();
      const subMatch = h.match(/"subscriberCountText":\{"simpleText":"([^"]+)"\}/);
      out.subscribers = subMatch?.[1];
      const videoMatch = h.match(/"videosCountText":\{"runs":\[\{"text":"([^"]+)"\}/);
      out.videos = videoMatch?.[1];
      const avatarMatch = h.match(/"avatar":\{"thumbnails":\[\{"url":"([^"]+)"/);
      out.avatar = avatarMatch?.[1];
      const channelMatch = h.match(/"channelId":"([^"]+)"/);
      out.channelId = channelMatch?.[1];
    }
  } catch { }
  return out;
}

// ─── Scan Twitter/X par username ─────────────────────────────────────────────
async function scanTwitter(username) {
  const out = { found: false };
  try {
    // Utilisation de l'API publique non authentifiée (endpoint obsolète mais souvent accessible)
    const r = await fetch(`https://api.allorigins.win/get?url=${encodeURIComponent(`https://x.com/${username}`)}`);
    const d = await r.json();
    const h = d.contents || "";
    if (h.includes('"screen_name"') || h.includes('twitter:title') || (h.includes(username) && h.includes("followers"))) {
      out.found = true;
      out.url = `https://x.com/${username}`;
      const nameMatch = h.match(/property="og:title" content="([^"]+)"/i);
      out.name = nameMatch?.[1]?.replace(/ \(@[^)]+\)/, "").trim();
      const descMatch = h.match(/property="og:description" content="([^"]{1,300})"/i);
      out.description = descMatch?.[1];
    }
  } catch { }
  return out;
}

// ─── Scan TikTok par username ─────────────────────────────────────────────────
async function scanTikTok(username) {
  const out = { found: false };
  try {
    const url = `https://www.tiktok.com/@${username}`;
    const r = await fetch(`https://api.allorigins.win/get?url=${encodeURIComponent(url)}`);
    const d = await r.json();
    const h = d.contents || "";
    if (h.includes('"uniqueId"') || h.includes('"followerCount"') || h.includes(`@${username}`)) {
      out.found = true;
      out.url = url;
      const nickMatch = h.match(/"nickname":"([^"]{1,60})"/);
      out.nickname = nickMatch?.[1];
      const uniqueMatch = h.match(/"uniqueId":"([^"]{1,50})"/);
      out.uniqueId = uniqueMatch?.[1];
      const bioMatch = h.match(/"signature":"([^"]{0,300})"/);
      out.bio = bioMatch?.[1];
      const follMatch = h.match(/"followerCount":(\d+)/);
      out.followers = follMatch ? Number(follMatch[1]).toLocaleString("fr-FR") : null;
      const likeMatch = h.match(/"heartCount":(\d+)/);
      out.likes = likeMatch ? Number(likeMatch[1]).toLocaleString("fr-FR") : null;
      const vidMatch = h.match(/"videoCount":(\d+)/);
      out.videos = vidMatch?.[1];
      const avatarMatch = h.match(/"avatarThumb":"([^"]+)"/);
      out.avatar = avatarMatch?.[1]?.replace(/\\u002F/g, "/");
      const verifiedMatch = h.match(/"verified":(true|false)/);
      out.verified = verifiedMatch?.[1] === "true";
    } else {
      // fallback: juste vérifier que la page existe (pas de 404)
      if (h.length > 500 && !h.includes("couldn't find") && !h.includes("404")) {
        out.found = true;
        out.url = url;
      }
    }
  } catch { }
  return out;
}

// ─── Scan Instagram par username ──────────────────────────────────────────────
async function scanInstagram(username) {
  const out = { found: false };
  try {
    // Try public profile API
    const r = await fetch(`https://api.allorigins.win/get?url=${encodeURIComponent(`https://www.instagram.com/${username}/?__a=1&__d=dis`)}`);
    const d = await r.json();
    try {
      const json = JSON.parse(d.contents);
      const user = json?.graphql?.user || json?.data?.user;
      if (user) {
        out.found = true;
        out.url = `https://www.instagram.com/${username}/`;
        out.username = user.username;
        out.name = user.full_name;
        out.bio = user.biography;
        out.followers = user.edge_followed_by?.count?.toLocaleString("fr-FR");
        out.following = user.edge_follow?.count?.toLocaleString("fr-FR");
        out.posts = user.edge_owner_to_timeline_media?.count;
        out.avatar = user.profile_pic_url_hd || user.profile_pic_url;
        out.verified = user.is_verified;
        out.private = user.is_private;
        out.external_url = user.external_url;
        return out;
      }
    } catch { }
    // Fallback scrape HTML
    const h = d.contents || "";
    if (h.length > 1000 && (h.includes('"username"') || h.includes(`"${username}"`)) && !h.includes("Page Not Found") && !h.includes("Sorry, this page")) {
      out.found = true;
      out.url = `https://www.instagram.com/${username}/`;
      const nameMatch = h.match(/property="og:title" content="([^"]+)"/i);
      out.name = nameMatch?.[1];
      const descMatch = h.match(/property="og:description" content="([^"]{1,300})"/i);
      out.description = descMatch?.[1];
    }
  } catch { }
  return out;
}

// ─── Vérificateur d'existence rapide ─────────────────────────────────────────
async function checkSocialExists(url, notFoundSignals = []) {
  try {
    const r = await fetch(`https://api.allorigins.win/get?url=${encodeURIComponent(url)}`);
    const d = await r.json();
    const h = d.contents || "";
    if (h.length < 300) return false;
    for (const sig of notFoundSignals) {
      if (h.toLowerCase().includes(sig.toLowerCase())) return false;
    }
    return true;
  } catch { return false; }
}

async function scanFacebook(username) {
  const out = { found: false };
  try {
    const url = `https://www.facebook.com/${username}`;
    const r = await fetch(`https://api.allorigins.win/get?url=${encodeURIComponent(url)}`);
    const d = await r.json();
    const h = d.contents || "";
    const notFound = h.includes("Page Not Found") || h.includes("pageNotFound") || h.includes("Cette page n") || h.includes("content not found");
    if (h.length > 500 && !notFound && (h.includes('og:title') || h.includes(username))) {
      out.found = true;
      out.url = url;
      const nameMatch = h.match(/property="og:title" content="([^"]+)"/i);
      out.name = nameMatch?.[1]?.trim();
      const descMatch = h.match(/property="og:description" content="([^"]{1,300})"/i);
      out.description = descMatch?.[1];
    }
  } catch { }
  return out;
}

// ─── Scan LinkedIn par nom ────────────────────────────────────────────────────
function linkedinSearchUrl(query) {
  return `https://www.linkedin.com/search/results/people/?keywords=${encodeURIComponent(query)}`;
}

async function scanUsername(u) {
  const out = {};
  await Promise.allSettled([
    (async () => {
      try {
        const [user, repos, events] = await Promise.all([
          get(`https://api.github.com/users/${u}`),
          get(`https://api.github.com/users/${u}/repos?sort=updated&per_page=8`),
          get(`https://api.github.com/users/${u}/events/public?per_page=5`),
        ]);
        out.github = { found: true, ...user,
          topRepos: repos.map(r => ({ name: r.name, stars: r.stargazers_count, lang: r.language, desc: r.description, fork: r.fork })),
          activity: events.map(e => ({ type: e.type, repo: e.repo?.name, date: e.created_at?.split("T")[0] })),
        };
      } catch { out.github = { found: false }; }
    })(),
    (async () => {
      try {
        const [user, posts] = await Promise.all([
          get(`https://www.reddit.com/user/${u}/about.json`),
          get(`https://www.reddit.com/user/${u}/submitted.json?limit=5`),
        ]);
        const d = user.data;
        out.reddit = { found: true,
          name: d.name, karma: d.total_karma, postKarma: d.link_karma, commentKarma: d.comment_karma,
          created: new Date(d.created_utc * 1000).toLocaleDateString("fr-FR"),
          verified: d.verified, gold: d.is_gold, mod: d.is_mod, icon: d.icon_img,
          posts: posts.data?.children?.map(p => ({ title: p.data.title, sub: p.data.subreddit, score: p.data.score })).slice(0, 5) || [],
        };
      } catch { out.reddit = { found: false }; }
    })(),
    (async () => {
      try {
        const user = await get(`https://hacker-news.firebaseio.com/v0/user/${u}.json`);
        if (!user) { out.hn = { found: false }; return; }
        const items = await Promise.allSettled((user.submitted || []).slice(0, 5).map(id => get(`https://hacker-news.firebaseio.com/v0/item/${id}.json`)));
        out.hn = { found: true, id: user.id, karma: user.karma,
          created: new Date(user.created * 1000).toLocaleDateString("fr-FR"),
          about: user.about?.replace(/<[^>]*>/g, ""),
          items: items.map(r => r.value).filter(Boolean).filter(i => i?.title).slice(0, 4),
        };
      } catch { out.hn = { found: false }; }
    })(),
    (async () => {
      try {
        const users = await get(`https://gitlab.com/api/v4/users?username=${u}`);
        if (!users?.length) { out.gitlab = { found: false }; return; }
        out.gitlab = { found: true, ...users[0] };
      } catch { out.gitlab = { found: false }; }
    })(),
    (async () => {
      try {
        const kb = await get(`https://keybase.io/_/api/1.0/user/lookup.json?username=${u}`);
        const them = kb.them?.[0];
        if (!them) { out.keybase = { found: false }; return; }
        out.keybase = { found: true,
          username: them.basics?.username,
          name: them.profile?.full_name,
          location: them.profile?.location,
          bio: them.profile?.bio,
          twitter: them.proofs_summary?.by_proof_type?.twitter?.[0]?.nametag,
          github: them.proofs_summary?.by_proof_type?.github?.[0]?.nametag,
          reddit: them.proofs_summary?.by_proof_type?.reddit?.[0]?.nametag,
          pgp: them.public_keys?.primary?.key_fingerprint,
        };
      } catch { out.keybase = { found: false }; }
    })(),
    (async () => {
      try {
        const npm = await get(`https://registry.npmjs.org/-/v1/search?text=maintainer:${u}&size=8`);
        out.npm = { found: npm.total > 0, total: npm.total,
          packages: npm.objects?.map(o => ({ name: o.package.name, desc: o.package.description, version: o.package.version, keywords: o.package.keywords?.slice(0, 4) })) || [],
        };
      } catch { out.npm = { found: false }; }
    })(),
    (async () => {
      try {
        const user = await get(`https://dev.to/api/users/by_username?url=${u}`);
        if (!user?.id) { out.devto = { found: false }; return; }
        const articles = await get(`https://dev.to/api/articles?username=${u}&per_page=5`);
        out.devto = { found: true, ...user,
          articles: articles.map(a => ({ title: a.title, tags: a.tag_list, reactions: a.positive_reactions_count, date: a.published_at?.split("T")[0] })),
        };
      } catch { out.devto = { found: false }; }
    })(),
    // ── Nouvelles plateformes ──
    (async () => { out.youtube = await scanYouTube(u); })(),
    (async () => { out.twitter = await scanTwitter(u); })(),
    (async () => { out.tiktok = await scanTikTok(u); })(),
    (async () => { out.instagram = await scanInstagram(u); })(),
    (async () => { out.facebook = await scanFacebook(u); })(),
  ]);
  return out;
}

async function scanCompany(query) {
  const out = { query };
  const enc = encodeURIComponent(query);

  // Tentative 1 : API recherche-entreprises (paramètres minimaux pour éviter le 400)
  try {
    const data = await get(`https://recherche-entreprises.api.gouv.fr/search?q=${enc}&per_page=5`);
    if (data?.results?.length) {
      // Pour chaque résultat, enrichir avec les détails du siège et dirigeants via l'API entreprise
      const enriched = await Promise.allSettled(
        data.results.slice(0, 5).map(async c => {
          try {
            const detail = await get(`https://recherche-entreprises.api.gouv.fr/search?q=${encodeURIComponent(c.siren)}&per_page=1`);
            const full = detail?.results?.[0] || c;
            return { ...c, ...full };
          } catch { return c; }
        })
      );
      out.results = enriched.map(r => r.value || r.reason || {}).filter(Boolean);
      out.total = data.total_results;
      return out;
    }
  } catch { }

  // Tentative 2 : API annuaire-entreprises via allorigins
  try {
    const r = await fetch(`https://api.allorigins.win/get?url=${encodeURIComponent(`https://recherche-entreprises.api.gouv.fr/search?q=${enc}&per_page=5`)}`);
    const d = await r.json();
    const data = JSON.parse(d.contents || "{}");
    if (data?.results?.length) {
      out.results = data.results;
      out.total = data.total_results;
      return out;
    }
  } catch { }

  out.results = [];
  out.error = "Aucun résultat trouvé. Vérifiez le nom de l'entreprise.";
  return out;
}

async function scanPhone(phone) {
  const out = { original: phone };
  const clean = phone.replace(/[\s().-]/g, "");
  out.clean = clean;
  const dialCodes = {
    "+1":"🇺🇸 USA/Canada","+33":"🇫🇷 France","+44":"🇬🇧 Royaume-Uni",
    "+49":"🇩🇪 Allemagne","+34":"🇪🇸 Espagne","+39":"🇮🇹 Italie",
    "+32":"🇧🇪 Belgique","+41":"🇨🇭 Suisse","+31":"🇳🇱 Pays-Bas",
    "+351":"🇵🇹 Portugal","+212":"🇲🇦 Maroc","+216":"🇹🇳 Tunisie",
    "+213":"🇩🇿 Algérie","+221":"🇸🇳 Sénégal","+225":"🇨🇮 Côte d'Ivoire",
  };
  for (const [code, country] of Object.entries(dialCodes)) {
    if (clean.startsWith(code)) { out.country = country; out.dialCode = code; break; }
  }
  if (out.dialCode === "+33" || clean.startsWith("0")) {
    const local = clean.startsWith("+33") ? "0" + clean.slice(3) : clean;
    out.local = local.replace(/(\d{2})(?=\d)/g, "$1 ").trim();
    const p = local.slice(0,2);
    out.lineType = {"06":"📱 Mobile","07":"📱 Mobile (Free/MVNO)","01":"🏠 Fixe ÎdF","02":"🏠 Fixe Nord-Ouest","03":"🏠 Fixe Nord-Est","04":"🏠 Fixe Sud-Est","05":"🏠 Fixe Sud-Ouest","08":"📞 Spécial","09":"💻 VoIP/Box"}[p] || "Inconnu";
    if (["06","07"].includes(p)) {
      const mp = {"060":"Orange","061":"Orange","062":"Orange","063":"SFR","064":"SFR","065":"SFR","066":"Bouygues","067":"Bouygues","068":"Bouygues","069":"SFR","070":"Free","071":"Orange","072":"Orange","073":"Bouygues","074":"Bouygues","075":"Orange","076":"SFR","077":"Bouygues","078":"SFR","079":"Free"};
      out.operator = mp[local.slice(0,3)] || "Orange / SFR / Bouygues / Free";
    }
  }
  return out;
}

async function scanPerson(name) {
  const out = { name };
  const enc = encodeURIComponent(name);
  // Pour les réseaux sociaux, on tente avec les parties du nom
  const parts = name.trim().split(/\s+/);
  const slug = parts.join("").toLowerCase();
  const slugDot = parts.join(".").toLowerCase();
  const slugUnderscore = parts.join("_").toLowerCase();

  await Promise.allSettled([
    get(`https://recherche-entreprises.api.gouv.fr/search?q=${enc}&per_page=8&include=siege,dirigeants`)
      .then(d => { out.companies = d.results || []; }).catch(() => { out.companies = []; }),
    get(`https://api.github.com/search/users?q=${enc}&per_page=5`)
      .then(async r => {
        const details = await Promise.allSettled((r.items || []).slice(0,3).map(u => get(`https://api.github.com/users/${u.login}`)));
        out.github = details.map(r => r.value).filter(Boolean);
      }).catch(() => { out.github = []; }),
    // Réseaux sociaux — on tente slug simple et slug avec point
    (async () => {
      const results = await Promise.allSettled([
        scanYouTube(slug),
        scanYouTube(slugDot),
      ]);
      const found = results.map(r => r.value).find(v => v?.found);
      out.youtube = found || { found: false };
    })(),
    (async () => {
      const results = await Promise.allSettled([
        scanTwitter(slug),
        scanTwitter(slugDot),
        scanTwitter(slugUnderscore),
      ]);
      const found = results.map(r => r.value).find(v => v?.found);
      out.twitter = found || { found: false };
    })(),
    (async () => {
      const results = await Promise.allSettled([
        scanTikTok(slug),
        scanTikTok(slugDot),
        scanTikTok(slugUnderscore),
      ]);
      const found = results.map(r => r.value).find(v => v?.found);
      out.tiktok = found || { found: false };
    })(),
    (async () => {
      const results = await Promise.allSettled([
        scanInstagram(slug),
        scanInstagram(slugDot),
        scanInstagram(slugUnderscore),
      ]);
      const found = results.map(r => r.value).find(v => v?.found);
      out.instagram = found || { found: false };
    })(),
    (async () => {
      const results = await Promise.allSettled([
        scanFacebook(slug),
        scanFacebook(slugDot),
        scanFacebook(slugUnderscore),
      ]);
      const found = results.map(r => r.value).find(v => v?.found);
      out.facebook = found || { found: false };
    })(),
    (async () => {
      // LinkedIn ne peut pas être scraped directement, on stocke l'URL de recherche
      out.linkedinUrl = linkedinSearchUrl(name);
    })(),
  ]);

  // Slugs pour les réseaux non-scrapés (liens de recherche directs)
  out.slugs = { slug, slugDot, slugUnderscore, enc: encodeURIComponent(name) };
  return out;
}

// ─── Sources OSINT externes ───────────────────────────────────────────────────
const OSINT_LINKS = {
  ip: [
    { label: "Shodan", url: q => `https://www.shodan.io/host/${q}` },
    { label: "Censys", url: q => `https://search.censys.io/search?resource=hosts&q=${q}` },
    { label: "AbuseIPDB", url: q => `https://www.abuseipdb.com/check/${q}` },
    { label: "GreyNoise", url: q => `https://viz.greynoise.io/ip/${q}` },
    { label: "VirusTotal", url: q => `https://www.virustotal.com/gui/ip-address/${q}` },
    { label: "IPInfo", url: q => `https://ipinfo.io/${q}` },
  ],
  domain: [
    { label: "Whois", url: q => `https://who.is/whois/${q}` },
    { label: "SecurityTrails", url: q => `https://securitytrails.com/domain/${q}` },
    { label: "VirusTotal", url: q => `https://www.virustotal.com/gui/domain/${q}` },
    { label: "URLScan", url: q => `https://urlscan.io/search/#domain:${q}` },
    { label: "BuiltWith", url: q => `https://builtwith.com/${q}` },
    { label: "Netcraft", url: q => `https://sitereport.netcraft.com/?url=${q}` },
    { label: "CRT.sh", url: q => `https://crt.sh/?q=${q}` },
    { label: "Wayback", url: q => `https://web.archive.org/web/*/${q}` },
  ],
  email: [
    { label: "HaveIBeenPwned", url: q => `https://haveibeenpwned.com/account/${encodeURIComponent(q)}` },
    { label: "Epieos", url: q => `https://epieos.com/?q=${encodeURIComponent(q)}` },
    { label: "Hunter", url: q => `https://hunter.io/search/${encodeURIComponent(q)}` },
    { label: "EmailRep", url: q => `https://emailrep.io/${encodeURIComponent(q)}` },
    { label: "DeHashed", url: q => `https://www.dehashed.com/search?query=${encodeURIComponent(q)}` },
    { label: "IntelX", url: q => `https://intelx.io/?s=${encodeURIComponent(q)}` },
    { label: "LeakCheck", url: q => `https://leakcheck.io/search?query=${encodeURIComponent(q)}` },
  ],
  username: [
    { label: "WhatsMyName", url: q => `https://whatsmyname.app/?q=${encodeURIComponent(q)}` },
    { label: "Namechk", url: q => `https://namechk.com/${encodeURIComponent(q)}` },
    { label: "UserSearch", url: q => `https://usersearch.org/results_normal.php?URL_username=${encodeURIComponent(q)}` },
    { label: "GitHub", url: q => `https://github.com/${encodeURIComponent(q)}` },
    { label: "GitLab", url: q => `https://gitlab.com/${encodeURIComponent(q)}` },
    { label: "Reddit", url: q => `https://reddit.com/user/${encodeURIComponent(q)}` },
    { label: "Keybase", url: q => `https://keybase.io/${encodeURIComponent(q)}` },
    { label: "YouTube", url: q => `https://www.youtube.com/@${encodeURIComponent(q)}` },
    { label: "X/Twitter", url: q => `https://x.com/${encodeURIComponent(q)}` },
    { label: "TikTok", url: q => `https://www.tiktok.com/@${encodeURIComponent(q)}` },
    { label: "Instagram", url: q => `https://www.instagram.com/${encodeURIComponent(q)}` },
  ],
  phone: [
    { label: "Truecaller", url: q => `https://www.truecaller.com/search/fr/${encodeURIComponent(q)}` },
    { label: "Sync.me", url: q => `https://sync.me/search/?number=${encodeURIComponent(q)}` },
    { label: "Tellows", url: q => `https://www.tellows.fr/num/${encodeURIComponent(q)}` },
    { label: "Whocalledme", url: q => `https://whocalledme.com/search/${encodeURIComponent(q)}` },
    { label: "Numlookup", url: q => `https://www.numlookup.com/search/${encodeURIComponent(q)}` },
  ],
  person: [
    { label: "LinkedIn", url: q => `https://www.linkedin.com/search/results/people/?keywords=${encodeURIComponent(q)}` },
    { label: "Facebook", url: q => `https://www.facebook.com/search/people?q=${encodeURIComponent(q)}` },
    { label: "Google", url: q => `https://www.google.com/search?q="${encodeURIComponent(q)}"` },
    { label: "YouTube", url: q => `https://www.youtube.com/results?search_query=${encodeURIComponent(q)}` },
    { label: "X/Twitter", url: q => `https://x.com/search?q=${encodeURIComponent(q)}&f=user` },
    { label: "TikTok", url: q => `https://www.tiktok.com/search/user?q=${encodeURIComponent(q)}` },
    { label: "Instagram", url: q => `https://www.instagram.com/explore/search/keyword/?q=${encodeURIComponent(q)}` },
    { label: "Pipl", url: q => `https://pipl.com/search/?q=${encodeURIComponent(q)}` },
    { label: "PeekYou", url: q => `https://peekyou.com/${encodeURIComponent(q)}` },
    { label: "IDCrawl", url: q => `https://www.idcrawl.com/u/${encodeURIComponent(q)}` },
  ],
};

// ─── UI Components ────────────────────────────────────────────────────────────

const s = {
  card: { background: "var(--bg2)", border: "1px solid var(--border)", borderRadius: 8, padding: "16px 20px", marginBottom: 12 },
  label: { fontFamily: "var(--mono)", fontSize: 11, color: "var(--text2)", minWidth: 170, flexShrink: 0, lineHeight: "22px" },
  val: { fontFamily: "var(--sans)", fontSize: 13, color: "var(--text)", wordBreak: "break-all", lineHeight: "22px" },
  sectionHead: { fontFamily: "var(--sans)", fontWeight: 600, fontSize: 12, color: "var(--text2)", letterSpacing: 1, textTransform: "uppercase", marginBottom: 10, paddingBottom: 8, borderBottom: "1px solid var(--border)" },
  badge: (color="#58a6ff") => ({ display:"inline-block", background: color+"22", border:`1px solid ${color}55`, color, fontFamily:"var(--mono)", fontSize:11, padding:"2px 8px", borderRadius:4, margin:"2px 3px 2px 0" }),
  pill: (ok) => ({ display:"inline-flex", alignItems:"center", gap:5, padding:"3px 10px", borderRadius:20, fontFamily:"var(--sans)", fontSize:12, fontWeight:500, background: ok ? "#3fb95022" : "#f8514922", color: ok ? "var(--green)" : "var(--red)", border:`1px solid ${ok ? "#3fb95044" : "#f8514944"}` }),
};

function Row({ k, v, mono }) {
  if (v === null || v === undefined || v === "" || v === false) return null;
  return (
    <div style={{ display: "flex", gap: 12, marginBottom: 4, alignItems: "flex-start" }}>
      <span style={s.label}>{k}</span>
      <span style={{ ...s.val, fontFamily: mono ? "var(--mono)" : "var(--sans)" }}>{String(v)}</span>
    </div>
  );
}

function Section({ title, icon, delay = "", children }) {
  return (
    <div className={`fade${delay}`} style={{ marginBottom: 20 }}>
      <div style={s.sectionHead}>{icon} {title}</div>
      {children}
    </div>
  );
}

function Card({ children, style = {} }) {
  return <div style={{ ...s.card, ...style }}>{children}</div>;
}

function Badge({ children, color = "var(--blue)" }) {
  return <span style={s.badge(color)}>{children}</span>;
}

function StatBox({ label, value, color = "var(--blue)" }) {
  return (
    <div style={{ background: "var(--bg3)", border: "1px solid var(--border)", borderRadius: 6, padding: "12px 14px", flex: 1, minWidth: 100 }}>
      <div style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--text2)", marginBottom: 4 }}>{label}</div>
      <div style={{ fontFamily: "var(--sans)", fontWeight: 700, fontSize: 18, color }}>{value}</div>
    </div>
  );
}

function Link({ href, label }) {
  if (!href) return null;
  return (
    <a href={href} target="_blank" rel="noopener noreferrer" style={{ color: "var(--blue)", fontFamily: "var(--mono)", fontSize: 11, textDecoration: "none", display: "inline-flex", alignItems: "center", gap: 4, padding: "3px 10px", border: "1px solid #58a6ff33", borderRadius: 4, margin: "3px 4px 3px 0", transition: "background .15s" }}
      onMouseEnter={e => e.currentTarget.style.background = "#58a6ff11"}
      onMouseLeave={e => e.currentTarget.style.background = "transparent"}
    >↗ {label}</a>
  );
}

function ExternalSources({ type, query }) {
  const links = OSINT_LINKS[type];
  if (!links?.length || !query) return null;
  return (
    <Section icon="🌍" title="Sources OSINT externes" delay="5">
      <Card>
        <div style={{ display: "flex", flexWrap: "wrap", gap: 6 }}>
          {links.map((l, i) => (
            <Link key={i} href={l.url(query)} label={l.label} />
          ))}
        </div>
      </Card>
    </Section>
  );
}

// ─── Composants réseaux sociaux ───────────────────────────────────────────────

function YouTubeCard({ d, delay = "3" }) {
  if (!d?.found) return null;
  return (
    <Section icon="▶️" title="YouTube" delay={delay}>
      <Card style={{ display: "flex", gap: 16, alignItems: "flex-start" }}>
        {d.avatar && <img src={d.avatar} alt="" style={{ width: 64, height: 64, borderRadius: "50%", border: "2px solid #ff000044", flexShrink: 0 }} onError={e => e.target.style.display="none"} />}
        <div style={{ flex: 1 }}>
          <Row k="Nom de la chaîne" v={d.name} />
          <Row k="ID chaîne" v={d.channelId} mono />
          <Row k="Abonnés" v={d.subscribers} />
          <Row k="Vidéos" v={d.videos} />
          <Row k="Description" v={d.description?.slice(0, 200)} />
          <Link href={d.url} label="Voir la chaîne" />
        </div>
      </Card>
    </Section>
  );
}

function TwitterCard({ d, delay = "3" }) {
  if (!d?.found) return null;
  return (
    <Section icon="𝕏" title="X / Twitter" delay={delay}>
      <Card>
        <Row k="Nom" v={d.name} />
        <Row k="Description" v={d.description?.slice(0, 200)} />
        <Link href={d.url} label="Voir le profil" />
      </Card>
    </Section>
  );
}

function TikTokCard({ d, delay = "4" }) {
  if (!d?.found) return null;
  return (
    <Section icon="🎵" title="TikTok" delay={delay}>
      <Card style={{ display: "flex", gap: 16, alignItems: "flex-start" }}>
        {d.avatar && <img src={d.avatar} alt="" style={{ width: 64, height: 64, borderRadius: "50%", border: "2px solid #ff008044", flexShrink: 0 }} onError={e => e.target.style.display="none"} />}
        <div style={{ flex: 1 }}>
          <Row k="Pseudo" v={d.nickname} />
          <Row k="@username" v={d.uniqueId} mono />
          <Row k="Bio" v={d.bio?.slice(0, 200)} />
          <div style={{ marginTop: 8, display: "flex", gap: 10, flexWrap: "wrap" }}>
            {d.followers && <StatBox label="Followers" value={d.followers} color="#ff0080" />}
            {d.likes && <StatBox label="Likes" value={d.likes} color="var(--red)" />}
            {d.videos && <StatBox label="Vidéos" value={d.videos} color="var(--orange)" />}
          </div>
          {d.verified && <div style={{ marginTop: 8 }}><Badge color="var(--blue)">✓ Compte vérifié</Badge></div>}
          <div style={{ marginTop: 8 }}><Link href={d.url} label="Voir le profil" /></div>
        </div>
      </Card>
    </Section>
  );
}

function InstagramCard({ d, delay = "4" }) {
  if (!d?.found) return null;
  return (
    <Section icon="📸" title="Instagram" delay={delay}>
      <Card style={{ display: "flex", gap: 16, alignItems: "flex-start" }}>
        {d.avatar && <img src={d.avatar} alt="" style={{ width: 64, height: 64, borderRadius: "50%", border: "2px solid #e1306c44", flexShrink: 0 }} onError={e => e.target.style.display="none"} />}
        <div style={{ flex: 1 }}>
          <Row k="Nom complet" v={d.name} />
          <Row k="Username" v={d.username} mono />
          <Row k="Bio" v={d.bio?.slice(0, 200)} />
          <Row k="Site externe" v={d.external_url} />
          <div style={{ marginTop: 8, display: "flex", gap: 10, flexWrap: "wrap" }}>
            {d.followers && <StatBox label="Followers" value={d.followers} color="#e1306c" />}
            {d.following && <StatBox label="Following" value={d.following} color="var(--purple)" />}
            {d.posts !== undefined && <StatBox label="Posts" value={d.posts} color="var(--orange)" />}
          </div>
          <div style={{ marginTop: 8, display: "flex", gap: 6, flexWrap: "wrap" }}>
            {d.verified && <Badge color="var(--blue)">✓ Vérifié</Badge>}
            {d.private && <Badge color="var(--orange)">🔒 Compte privé</Badge>}
          </div>
          {d.description && <Row k="Description" v={d.description?.slice(0, 200)} />}
          <div style={{ marginTop: 8 }}><Link href={d.url} label="Voir le profil" /></div>
        </div>
      </Card>
    </Section>
  );
}

function FacebookCard({ d, delay = "4" }) {
  if (!d?.found) return null;
  return (
    <Section icon="🔵" title="Facebook" delay={delay}>
      <Card>
        <Row k="Nom" v={d.name} />
        <Row k="Description" v={d.description?.slice(0, 200)} />
        <div style={{ marginTop: 8 }}><Link href={d.url} label="Voir le profil" /></div>
      </Card>
    </Section>
  );
}

// ─── Social Profile Button ────────────────────────────────────────────────────
function SocialProfileBlock({ platforms, summary }) {
  return (
    <div style={{
      background: "linear-gradient(135deg, #0d1117 0%, #161b22 100%)",
      border: "1px solid #30363d",
      borderRadius: 12,
      overflow: "hidden",
      marginBottom: 20,
    }}>
      <div style={{ padding: "18px 24px", borderBottom: "1px solid #30363d", textAlign: "center" }}>
        <div style={{ fontFamily: "var(--mono)", fontSize: 11, color: "#58a6ff", letterSpacing: 3, textTransform: "uppercase", marginBottom: 4 }}>
          Résultats de recherche — Réseaux Sociaux
        </div>
        {summary && <div style={{ fontFamily: "var(--sans)", fontSize: 12, color: "var(--text)", opacity: 0.9, marginTop: 4 }}>{summary}</div>}
      </div>
      <div style={{ padding: "8px 24px" }}>
        {platforms.map((p, i) => (
          <div key={i} style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "12px 0", borderBottom: i < platforms.length - 1 ? "1px solid #ffffff08" : "none" }}>
            <div style={{ display: "flex", flexDirection: "column", gap: 4 }}>
              <span style={{ display: "flex", alignItems: "center", gap: 10, fontFamily: "var(--sans)", fontSize: 13, color: "var(--text2)" }}>
                <span style={{ fontSize: 18 }}>{p.icon}</span>
                {p.label}
              </span>
              {p.detail && <span style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--text3)", marginLeft: 28 }}>{p.detail}</span>}
            </div>
            {p.found && p.url ? (
              <a href={p.url} target="_blank" rel="noopener noreferrer"
                style={{
                  display: "inline-flex", alignItems: "center", gap: 6,
                  padding: "6px 16px", borderRadius: 999,
                  background: "#58a6ff22", border: "1px solid #58a6ff55",
                  color: "#58c8ff", fontFamily: "var(--mono)", fontSize: 11,
                  textDecoration: "none", transition: "all .15s",
                }}
                onMouseEnter={e => { e.currentTarget.style.background = "#58a6ff33"; }}
                onMouseLeave={e => { e.currentTarget.style.background = "#58a6ff22"; }}
              >
                Voir le profil
              </a>
            ) : p.found === false ? (
              <span style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--text3)" }}>Non trouvé</span>
            ) : (
              <a href={p.url} target="_blank" rel="noopener noreferrer"
                style={{
                  display: "inline-flex", alignItems: "center", gap: 6,
                  padding: "6px 16px", borderRadius: 999,
                  background: "#3fb95022", border: "1px solid #3fb95055",
                  color: "#3fb950", fontFamily: "var(--mono)", fontSize: 11,
                  textDecoration: "none", transition: "all .15s",
                }}
                onMouseEnter={e => { e.currentTarget.style.background = "#3fb95033"; }}
                onMouseLeave={e => { e.currentTarget.style.background = "#3fb95022"; }}
              >
                Rechercher
              </a>
            )}
          </div>
        ))}
      </div>
      <div style={{ padding: "10px 24px", borderTop: "1px solid #30363d", textAlign: "center" }}>
        <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text3)" }}>
          Données extraites en temps réel via APIs publiques
        </span>
      </div>
    </div>
  );
}

function IPInfoRow({ icon, label, value, mono }) {
  if (!value && value !== 0) return null;
  return (
    <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "10px 0", borderBottom: "1px solid #ffffff08" }}>
      <span style={{ display: "flex", alignItems: "center", gap: 10, fontFamily: "var(--sans)", fontSize: 13, color: "var(--text2)" }}>
        <span style={{ fontSize: 16 }}>{icon}</span>
        {label}
      </span>
      <span style={{ fontFamily: mono ? "var(--mono)" : "var(--sans)", fontSize: 13, color: "#58c8ff", fontWeight: 500 }}>{String(value)}</span>
    </div>
  );
}

function IPResult({ d }) {
  const m = d.merged || {};
  const address = [m.zip, m.city, m.region, m.country].filter(Boolean).join(", ");
  return (
    <div className="fade" style={{ marginBottom: 20 }}>
      <div style={{
        background: "linear-gradient(135deg, #0d1117 0%, #161b22 100%)",
        border: "1px solid #30363d",
        borderRadius: 12,
        overflow: "hidden",
      }}>
        <div style={{ padding: "18px 24px", borderBottom: "1px solid #30363d", textAlign: "center" }}>
          <div style={{ fontFamily: "var(--mono)", fontSize: 11, color: "#58a6ff", letterSpacing: 3, textTransform: "uppercase", marginBottom: 4 }}>
            Résultats de recherche — IP
          </div>
        </div>
        <div style={{ padding: "0 24px" }}>
          <IPInfoRow icon="🌐" label="IP" value={m.ip} mono />
          <IPInfoRow icon="🌍" label="Pays" value={m.country && m.countryCode ? `${m.country} (${m.countryCode})` : m.country} />
          <IPInfoRow icon="📌" label="Région" value={m.region} />
          <IPInfoRow icon="🏙️" label="Ville" value={m.city} />
          <IPInfoRow icon="📬" label="Code postal" value={m.zip} />
          <IPInfoRow icon="📍" label="Coordonnées" value={m.lat && m.lon ? `${m.lat}, ${m.lon}` : null} mono />
          <IPInfoRow icon="🕒" label="Fuseau horaire" value={m.timezone} mono />
          <IPInfoRow icon="🛰️" label="FAI" value={m.isp || m.org} />
          <IPInfoRow icon="🏢" label="Organisation" value={m.org} />
          <IPInfoRow icon="🔢" label="ASN" value={m.asn} mono />
          <IPInfoRow icon="⚠️" label="Statut" value={[m.proxy && 'Proxy', m.hosting && 'Hébergement', m.tor && 'TOR'].filter(Boolean).join(' · ')} />
        </div>
        <div style={{ padding: "10px 24px", borderTop: "1px solid #30363d", textAlign: "center" }}>
          <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text3)" }}>
            Données extraites en temps réel via APIs publiques
          </span>
        </div>
      </div>
    </div>
  );
}

function DomainResult({ d }) {
  return (
    <>
      {d.page?.title && (
        <Section icon="🌍" title="Informations du site" delay="">
          <Card>
            <Row k="Titre" v={d.page.title} />
            <Row k="Description" v={d.page.desc} />
            <Row k="Technologie" v={d.page.generator} />
            <Row k="Taille HTML" v={d.page.size && `${d.page.size} Ko`} />
          </Card>
        </Section>
      )}
      {d.serverGeo && (
        <Section icon="🖥️" title="Serveur" delay="2">
          <Card>
            <Row k="IP" v={d.dns?.A?.[0]} mono />
            <Row k="Pays" v={d.serverGeo.country} />
            <Row k="Ville" v={d.serverGeo.city} />
            <Row k="FAI" v={d.serverGeo.isp} />
            <Row k="Organisation" v={d.serverGeo.org} />
            <Row k="ASN" v={d.serverGeo.as} mono />
            <div style={{ marginTop: 8 }}>
              {d.serverGeo.hosting && <Badge color="var(--blue)">🖥️ Hébergement/CDN</Badge>}
              {d.serverGeo.proxy && <Badge color="var(--orange)">⚠️ Proxy/CDN</Badge>}
            </div>
            {d.shodan?.ports?.length > 0 && (
              <div style={{ marginTop: 10 }}>
                <div style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--text2)", marginBottom: 6 }}>PORTS OUVERTS</div>
                {d.shodan.ports.map(p => <Badge key={p}>{p}</Badge>)}
                {d.shodan.vulns?.map((v, i) => <Badge key={i} color="var(--red)">{v}</Badge>)}
              </div>
            )}
          </Card>
        </Section>
      )}
      {Object.keys(d.dns || {}).length > 0 && (
        <Section icon="🔗" title="Enregistrements DNS" delay="2">
          <Card>
            {Object.entries(d.dns).map(([type, recs]) => (
              <div key={type} style={{ marginBottom: 8 }}>
                <span style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--orange)", display: "inline-block", width: 50 }}>{type}</span>
                {recs.map((r, i) => <Badge key={i}>{r.replace(/"/g,"")}</Badge>)}
              </div>
            ))}
          </Card>
        </Section>
      )}
      {d.subdomains?.length > 0 && (
        <Section icon="🌿" title={`Sous-domaines (${d.subdomains.length} via crt.sh)`} delay="3">
          <Card>{d.subdomains.map((s, i) => <Badge key={i}>{s}</Badge>)}</Card>
        </Section>
      )}
      {d.certs?.length > 0 && (
        <Section icon="🔒" title="Certificats SSL" delay="3">
          {d.certs.map((c, i) => (
            <Card key={i}>
              <Row k="Common Name" v={c.cn} mono />
              <Row k="Émetteur" v={c.issuer} />
              <Row k="Valide du" v={c.from} />
              <Row k="Au" v={c.to} />
            </Card>
          ))}
        </Section>
      )}
      {d.wayback && (
        <Section icon="🕰️" title="Wayback Machine" delay="4">
          <Card>
            <Row k="Dernier snapshot" v={d.wayback.timestamp} mono />
            <Row k="Status HTTP" v={d.wayback.status} />
            {d.wayback.url && <Link href={d.wayback.url} label="Voir l'archive" />}
          </Card>
        </Section>
      )}
      <ExternalSources type="domain" query={d.domain || ""} />
    </>
  );
}

function EmailResult({ d }) {
  return (
    <>
      <Section icon="✉️" title="Analyse de l'email" delay="">
        <Card>
          <Row k="Email" v={d.email} mono />
          <Row k="Format" v={d.valid ? "✓ Valide" : "✗ Invalide"} />
          <Row k="Domaine" v={d.domain} mono />
          <Row k="Fournisseur" v={d.provider} />
        </Card>
      </Section>
      {d.gravatar ? (
        <Section icon="👤" title="Profil Gravatar trouvé" delay="2">
          <Card style={{ display: "flex", gap: 16 }}>
            <img src={d.gravatar.photos?.[0]?.value || `https://www.gravatar.com/avatar/${d.hash}?s=90`} alt="" style={{ width: 80, height: 80, borderRadius: 6, border: "1px solid var(--border)", flexShrink: 0 }} />
            <div style={{ flex: 1 }}>
              <Row k="Nom affiché" v={d.gravatar.displayName} />
              <Row k="Nom complet" v={d.gravatar.name?.formatted} />
              <Row k="Localisation" v={d.gravatar.currentLocation} />
              <Row k="Bio" v={d.gravatar.aboutMe} />
              {d.gravatar.accounts?.map((a, i) => <Badge key={i} color="var(--purple)">{a.shortname}</Badge>)}
              {d.gravatar.urls?.map((u, i) => <Link key={i} href={u.value} label={u.title || "Lien"} />)}
            </div>
          </Card>
        </Section>
      ) : d.hash && (
        <Section icon="👤" title="Gravatar" delay="2">
          <Card style={{ display: "flex", gap: 16, alignItems: "center" }}>
            <img src={`https://www.gravatar.com/avatar/${d.hash}?s=70&d=identicon`} alt="" style={{ width: 60, height: 60, borderRadius: 6, border: "1px solid var(--border)" }} />
            <div style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text2)" }}>Aucun profil Gravatar public trouvé<br /><span style={{ fontSize: 10 }}>Avatar identicon généré depuis le hash</span></div>
          </Card>
        </Section>
      )}
      <Section icon="📨" title="Configuration email du domaine" delay="3">
        <Card>
          {d.mx?.map((r, i) => <Row key={i} k={i === 0 ? "Serveurs MX" : ""} v={r} mono />)}
          {d.spf?.map((r, i) => <Row key={i} k="SPF" v={r} mono />)}
          {d.dmarc?.map((r, i) => <Row key={i} k="DMARC" v={r} mono />)}
          {!d.mx?.length && !d.spf?.length && !d.dmarc?.length && <div style={{ color: "var(--text2)", fontFamily: "var(--mono)", fontSize: 12 }}>Aucun enregistrement email trouvé</div>}
        </Card>
      </Section>
      <ExternalSources type="email" query={d.email || ""} />
    </>
  );
}

function UsernameResult({ d }) {
  const u = d.username || "";
  const enc = encodeURIComponent(u);
  const socialPlatforms = [
    { icon: "🎵", label: "TikTok",    found: d.tiktok?.found,    url: d.tiktok?.url    || `https://www.tiktok.com/@${u}`,   detail: d.tiktok?.uniqueId || d.tiktok?.nickname || "Aucun compte détecté" },
    { icon: "🔵", label: "Facebook",  found: d.facebook?.found,  url: d.facebook?.url  || `https://www.facebook.com/${u}`,  detail: d.facebook?.name || "Aucun compte détecté" },
    { icon: "📸", label: "Instagram", found: d.instagram?.found, url: d.instagram?.url || `https://www.instagram.com/${u}`, detail: d.instagram?.username || d.instagram?.name || "Aucun compte détecté" },
    { icon: "💻", label: "GitHub",    found: d.github?.found,    url: d.github?.html_url || `https://github.com/${u}`,      detail: d.github?.login || "Aucun compte détecté" },
    { icon: "🎮", label: "Discord",   found: null,               url: `https://discord.com/users/${u}`,                    detail: `Rechercher @${u}` },
  ];

  return (
    <>
      <div className="fade" style={{ marginBottom: 20 }}>
        <SocialProfileBlock platforms={socialPlatforms} summary="TikTok • Facebook • Instagram • GitHub • Discord" />
      </div>

      {/* Détails TikTok */}
      {d.tiktok?.found && (
        <Section icon="🎵" title="TikTok — Détails" delay="2">
          <Card style={{ display: "flex", gap: 16, alignItems: "flex-start" }}>
            {d.tiktok.avatar && <img src={d.tiktok.avatar} alt="" style={{ width: 64, height: 64, borderRadius: "50%", border: "2px solid #ff008044", flexShrink: 0 }} onError={e => e.target.style.display="none"} />}
            <div style={{ flex: 1 }}>
              <Row k="Pseudo" v={d.tiktok.nickname} />
              <Row k="@username" v={d.tiktok.uniqueId} mono />
              <Row k="Bio" v={d.tiktok.bio?.slice(0, 200)} />
              <div style={{ marginTop: 8, display: "flex", gap: 10, flexWrap: "wrap" }}>
                {d.tiktok.followers && <StatBox label="Followers" value={d.tiktok.followers} color="#ff0080" />}
                {d.tiktok.likes && <StatBox label="Likes" value={d.tiktok.likes} color="var(--red)" />}
                {d.tiktok.videos && <StatBox label="Vidéos" value={d.tiktok.videos} color="var(--orange)" />}
              </div>
              {d.tiktok.verified && <div style={{ marginTop: 8 }}><Badge color="var(--blue)">✓ Compte vérifié</Badge></div>}
            </div>
          </Card>
        </Section>
      )}

      {/* Détails Instagram */}
      {d.instagram?.found && (
        <Section icon="📸" title="Instagram — Détails" delay="3">
          <Card style={{ display: "flex", gap: 16, alignItems: "flex-start" }}>
            {d.instagram.avatar && <img src={d.instagram.avatar} alt="" style={{ width: 64, height: 64, borderRadius: "50%", border: "2px solid #e1306c44", flexShrink: 0 }} onError={e => e.target.style.display="none"} />}
            <div style={{ flex: 1 }}>
              <Row k="Nom complet" v={d.instagram.name} />
              <Row k="Username" v={d.instagram.username} mono />
              <Row k="Bio" v={d.instagram.bio?.slice(0, 200)} />
              <Row k="Site externe" v={d.instagram.external_url} />
              <div style={{ marginTop: 8, display: "flex", gap: 10, flexWrap: "wrap" }}>
                {d.instagram.followers && <StatBox label="Followers" value={d.instagram.followers} color="#e1306c" />}
                {d.instagram.following && <StatBox label="Following" value={d.instagram.following} color="var(--purple)" />}
                {d.instagram.posts !== undefined && <StatBox label="Posts" value={d.instagram.posts} color="var(--orange)" />}
              </div>
              <div style={{ marginTop: 8, display: "flex", gap: 6, flexWrap: "wrap" }}>
                {d.instagram.verified && <Badge color="var(--blue)">✓ Vérifié</Badge>}
                {d.instagram.private && <Badge color="var(--orange)">🔒 Compte privé</Badge>}
              </div>
            </div>
          </Card>
        </Section>
      )}

      {/* Détails GitHub */}
      {d.github?.found && (
        <Section icon="💻" title="GitHub — Détails" delay="3">
          <Card style={{ display: "flex", gap: 16, alignItems: "flex-start" }}>
            {d.github.avatar_url && <img src={d.github.avatar_url} alt="" style={{ width: 72, height: 72, borderRadius: 8, border: "1px solid var(--border)", flexShrink: 0 }} />}
            <div style={{ flex: 1 }}>
              <Row k="Login" v={d.github.login} mono />
              <Row k="Nom" v={d.github.name} />
              <Row k="Bio" v={d.github.bio} />
              <Row k="Localisation" v={d.github.location} />
              <Row k="Email" v={d.github.email} />
              <Row k="Créé le" v={d.github.created_at?.split("T")[0]} mono />
              <div style={{ marginTop: 8, display: "flex", gap: 10, flexWrap: "wrap" }}>
                <StatBox label="Followers" value={d.github.followers} color="var(--blue)" />
                <StatBox label="Repos" value={d.github.public_repos} color="var(--purple)" />
              </div>
            </div>
          </Card>
          {d.github.topRepos?.length > 0 && (
            <Card>
              <div style={s.sectionHead}>Dépôts récents</div>
              {d.github.topRepos.map((r, i) => (
                <div key={i} style={{ display: "flex", justifyContent: "space-between", padding: "7px 0", borderTop: i > 0 ? "1px solid var(--border)" : "none", alignItems: "center" }}>
                  <div>
                    <span style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--blue)" }}>{r.name}</span>
                    {r.desc && <span style={{ color: "var(--text2)", fontSize: 11, marginLeft: 8 }}>{r.desc.slice(0, 55)}</span>}
                  </div>
                  <div style={{ display: "flex", gap: 4 }}>
                    {r.lang && <Badge color="var(--orange)">{r.lang}</Badge>}
                    {r.stars > 0 && <Badge color="var(--green)">⭐ {r.stars}</Badge>}
                  </div>
                </div>
              ))}
            </Card>
          )}
        </Section>
      )}
    </>
  );
}

function CompanyResult({ d }) {
  if (!d.results?.length) return (
    <div style={{ background: "var(--bg2)", border: "1px solid var(--border)", borderRadius: 8, padding: "20px 24px", color: "var(--text2)", fontFamily: "var(--mono)", fontSize: 12, textAlign: "center" }}>
      <div style={{ fontSize: 32, marginBottom: 10 }}>🏢</div>
      <div style={{ color: "var(--text)", marginBottom: 6 }}>{d.error || "Aucun résultat trouvé."}</div>
      <div style={{ fontSize: 11, color: "var(--text3)" }}>Essayez avec le nom exact, le SIREN ou la ville</div>
    </div>
  );

  return (
    <>
      {d.results.map((c, i) => {
        const nom = c.nom_complet || c.denomination || "";
        const siren = c.siren || "";
        const siret = c.siege?.siret || "";
        const ville = c.siege?.libelle_commune || "";
        const cp = c.siege?.code_postal || "";
        const adresse = [
          c.siege?.numero_voie,
          c.siege?.type_voie,
          c.siege?.libelle_voie,
          cp,
          ville
        ].filter(Boolean).join(" ");

        // Date de création
        const dateCreation = c.date_creation
          ? new Date(c.date_creation).toLocaleDateString("fr-FR", { day: "2-digit", month: "long", year: "numeric" })
          : c.annee_creation ? `${c.annee_creation}` : null;

        // Dirigeant principal
        const dirigeants = c.dirigeants || [];
        const dirPrincipal = dirigeants[0];
        const nomDir = dirPrincipal
          ? (`${dirPrincipal.prenom || ""} ${dirPrincipal.nom || dirPrincipal.denomination || ""}`).trim()
          : null;
        const qualiteDir = dirPrincipal?.qualite || null;

        // Statut
        const actif = c.etat_administratif === "A";
        const formeJuridique = c.libelle_nature_juridique_entreprise || c.categorie_juridique || "";
        const activite = c.libelle_activite_principale_entreprise || "";

        // Nom commercial uniquement (sans forme juridique) pour les réseaux
        const nomCommercial = c.denomination || c.nom_commercial || nom;
        const slug = nomCommercial.toLowerCase().replace(/\s+/g, "").replace(/[^a-z0-9]/g, "");
        const enc = encodeURIComponent(nomCommercial);

        const socialLinks = [
          { icon: "📸", label: "Instagram",  url: `https://www.instagram.com/${slug}`, color: "#e1306c" },
          { icon: "🎵", label: "TikTok",     url: `https://www.tiktok.com/@${slug}`,  color: "#ff0050" },
          { icon: "🔵", label: "Facebook",   url: `https://www.facebook.com/search/top?q=${enc}`, color: "#1877f2" },
          { icon: "💼", label: "LinkedIn",   url: `https://www.linkedin.com/search/results/companies/?keywords=${enc}`, color: "#0a66c2" },
          { icon: "🐦", label: "X / Twitter",url: `https://x.com/search?q=${enc}`,  color: "#1d9bf0" },
          { icon: "▶️",  label: "YouTube",   url: `https://www.youtube.com/results?search_query=${enc}`, color: "#ff0000" },
        ];

        return (
          <div key={i} className="fade" style={{ marginBottom: 20 }}>
            <div style={{
              background: "linear-gradient(135deg, #0d1117 0%, #161b22 100%)",
              border: "1px solid #30363d",
              borderRadius: 12,
              overflow: "hidden",
            }}>
              {/* Header */}
              <div style={{ padding: "18px 24px", borderBottom: "1px solid #30363d", textAlign: "center" }}>
                <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "#58a6ff", letterSpacing: 3, textTransform: "uppercase", marginBottom: 6 }}>
                  Résultats de recherche — Entreprise
                </div>
                <div style={{ fontFamily: "var(--sans)", fontWeight: 700, fontSize: 17, color: "var(--text)", marginBottom: 4 }}>{nom}</div>
                <div style={{ display: "flex", justifyContent: "center", gap: 8, flexWrap: "wrap" }}>
                  <span style={{ fontFamily: "var(--mono)", fontSize: 11, padding: "2px 10px", borderRadius: 999, background: actif ? "#3fb95022" : "#f8514922", color: actif ? "#3fb950" : "#f85149", border: `1px solid ${actif ? "#3fb95044" : "#f8514944"}` }}>
                    {actif ? "✅ Active" : "❌ Fermée"}
                  </span>
                  {siren && (
                    <span style={{ fontFamily: "var(--mono)", fontSize: 11, padding: "2px 10px", borderRadius: 999, background: "#ffffff0a", color: "var(--text2)", border: "1px solid var(--border)" }}>
                      SIREN {siren}
                    </span>
                  )}
                </div>
              </div>

              {/* Données principales — style IP locator */}
              <div style={{ padding: "0 24px" }}>
                {nomDir && (
                  <IPInfoRow icon="👤" label={`Nom Prénom Créateur${qualiteDir ? ` (${qualiteDir})` : ""} :`} value={nomDir} />
                )}
                {dateCreation && (
                  <IPInfoRow icon="📅" label="Date de création :" value={dateCreation} />
                )}
                {adresse && (
                  <IPInfoRow icon="🏢" label="Siège :" value={adresse} />
                )}
                {activite && (
                  <IPInfoRow icon="⚙️" label="Activité :" value={activite} />
                )}
                {formeJuridique && (
                  <IPInfoRow icon="📋" label="Forme juridique :" value={formeJuridique} />
                )}
                {c.tranche_effectif_salarie && (
                  <IPInfoRow icon="👥" label="Effectif :" value={c.tranche_effectif_salarie} />
                )}
                {/* Autres dirigeants */}
                {dirigeants.length > 1 && (
                  <div style={{ display: "flex", justifyContent: "space-between", alignItems: "flex-start", padding: "10px 0", borderBottom: "1px solid #ffffff08" }}>
                    <span style={{ display: "flex", alignItems: "center", gap: 10, fontFamily: "var(--sans)", fontSize: 13, color: "var(--text2)" }}>
                      <span style={{ fontSize: 16 }}>👥</span>
                      Dirigeants :
                    </span>
                    <div style={{ display: "flex", flexDirection: "column", alignItems: "flex-end", gap: 3 }}>
                      {dirigeants.slice(0, 4).map((dir, j) => (
                        <span key={j} style={{ fontFamily: "var(--sans)", fontSize: 12, color: "#58c8ff" }}>
                          {(`${dir.prenom || ""} ${dir.nom || dir.denomination || ""}`).trim()}
                          {dir.qualite && <span style={{ color: "var(--text3)", marginLeft: 4 }}>({dir.qualite})</span>}
                        </span>
                      ))}
                    </div>
                  </div>
                )}
              </div>

              {/* Réseaux sociaux */}
              <div style={{ padding: "16px 24px", borderTop: "1px solid #30363d" }}>
                <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text3)", letterSpacing: 2, marginBottom: 10 }}>RECHERCHER SUR LES RÉSEAUX</div>
                <div style={{ display: "flex", flexWrap: "wrap", gap: 8 }}>
                  {socialLinks.map((sl, j) => (
                    <a key={j} href={sl.url} target="_blank" rel="noopener noreferrer"
                      style={{
                        display: "inline-flex", alignItems: "center", gap: 6,
                        padding: "7px 14px", borderRadius: 8,
                        background: "#ffffff08", border: "1px solid #ffffff15",
                        color: "var(--text)", fontFamily: "var(--sans)", fontWeight: 500, fontSize: 12,
                        textDecoration: "none", transition: "all .15s",
                      }}
                      onMouseEnter={e => { e.currentTarget.style.background = sl.color + "22"; e.currentTarget.style.borderColor = sl.color + "55"; e.currentTarget.style.color = sl.color; }}
                      onMouseLeave={e => { e.currentTarget.style.background = "#ffffff08"; e.currentTarget.style.borderColor = "#ffffff15"; e.currentTarget.style.color = "var(--text)"; }}
                    >
                      {sl.icon} {sl.label}
                    </a>
                  ))}
                </div>
              </div>

              {/* Liens officiels */}
              <div style={{ padding: "12px 24px", borderTop: "1px solid #30363d", display: "flex", gap: 8, flexWrap: "wrap" }}>
                <a href={`https://annuaire-entreprises.data.gouv.fr/entreprise/${siren}`} target="_blank" rel="noopener noreferrer"
                  style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "6px 14px", borderRadius: 6, background: "#3fb95022", border: "1px solid #3fb95044", color: "#3fb950", fontFamily: "var(--mono)", fontSize: 11, textDecoration: "none" }}>
                  🏛️ Annuaire officiel ↗
                </a>
                {siren && (
                  <a href={`https://www.pappers.fr/entreprise/${siren}`} target="_blank" rel="noopener noreferrer"
                    style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "6px 14px", borderRadius: 6, background: "#58a6ff22", border: "1px solid #58a6ff44", color: "#58c8ff", fontFamily: "var(--mono)", fontSize: 11, textDecoration: "none" }}>
                    📄 Pappers ↗
                  </a>
                )}
              </div>

              <div style={{ padding: "8px 24px", borderTop: "1px solid #30363d", textAlign: "center" }}>
                <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text3)" }}>Données extraites via APIs publiques · INSEE · Registre du Commerce</span>
              </div>
            </div>
          </div>
        );
      })}
    </>
  );
}

function PhoneResult({ d }) {
  return (
    <>
      <div className="fade" style={{ marginBottom: 20 }}>
        <div style={{
          background: "linear-gradient(135deg, #0d1117 0%, #161b22 100%)",
          border: "1px solid #30363d",
          borderRadius: 12,
          overflow: "hidden",
        }}>
          <div style={{ padding: "18px 24px", borderBottom: "1px solid #30363d", textAlign: "center" }}>
            <div style={{ fontFamily: "var(--mono)", fontSize: 11, color: "#58a6ff", letterSpacing: 3, textTransform: "uppercase" }}>
              Résultats de recherche — Téléphone
            </div>
          </div>
          <div style={{ padding: "0 24px" }}>
            <IPInfoRow icon="📞" label="Numéro" value={d.local || d.clean || d.original} mono />
            <IPInfoRow icon="🌍" label="Pays" value={d.country} />
            <IPInfoRow icon="📡" label="Indicatif" value={d.dialCode} mono />
            <IPInfoRow icon="📶" label="Type de ligne" value={d.lineType} />
            <IPInfoRow icon="🏢" label="Opérateur" value={d.operator} />
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "12px 0", borderBottom: "1px solid #ffffff08" }}>
              <span style={{ display: "flex", alignItems: "center", gap: 10, fontFamily: "var(--sans)", fontSize: 13, color: "var(--text2)" }}>
                <span style={{ fontSize: 16 }}>👤</span>
                Nom / Prénom
              </span>
              <a href={`https://www.pagesjaunes.fr/pagesblanches/recherche?quoiqui=&ou=${encodeURIComponent(d.clean || d.original)}`} target="_blank" rel="noopener noreferrer"
                style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "5px 14px", borderRadius: 6, background: "#58a6ff22", border: "1px solid #58a6ff55", color: "#58c8ff", fontFamily: "var(--mono)", fontSize: 11, textDecoration: "none" }}>
                Pages Blanches ↗
              </a>
            </div>
            <div style={{ display: "flex", justifyContent: "space-between", alignItems: "center", padding: "12px 0" }}>
              <span style={{ display: "flex", alignItems: "center", gap: 10, fontFamily: "var(--sans)", fontSize: 13, color: "var(--text2)" }}>
                <span style={{ fontSize: 16 }}>🔍</span>
                Identité caller
              </span>
              <a href={`https://www.truecaller.com/search/fr/${d.clean || d.original}`} target="_blank" rel="noopener noreferrer"
                style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "5px 14px", borderRadius: 6, background: "#3fb95022", border: "1px solid #3fb95055", color: "#3fb950", fontFamily: "var(--mono)", fontSize: 11, textDecoration: "none" }}>
                Truecaller ↗
              </a>
            </div>
          </div>
          <div style={{ padding: "10px 24px", borderTop: "1px solid #30363d", textAlign: "center" }}>
            <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text3)" }}>
              Données extraites en temps réel via APIs publiques
            </span>
          </div>
        </div>
      </div>
    </>
  );
}

function PersonResult({ d }) {
  const s = d.slugs || {};
  const slug = s.slug || "";
  const slugDot = s.slugDot || "";
  const enc = s.enc || encodeURIComponent(d.name || "");

  // Plateformes scrapées (avec statut trouvé/non trouvé)
  const socialPlatforms = [
    { icon: "📸", label: "Instagram", found: d.instagram?.found, url: d.instagram?.url || `https://www.instagram.com/${slug}`, detail: d.instagram?.username || d.instagram?.name || slug, color: "#e1306c" },
    { icon: "🎵", label: "TikTok",    found: d.tiktok?.found,    url: d.tiktok?.url    || `https://www.tiktok.com/@${slug}`,   detail: d.tiktok?.uniqueId || d.tiktok?.nickname || slug,    color: "#ff0050" },
    { icon: "🐦", label: "X / Twitter", found: d.twitter?.found, url: d.twitter?.url  || `https://x.com/${slug}`,              detail: d.twitter?.name || slug,                               color: "#1d9bf0" },
    { icon: "🔵", label: "Facebook",  found: d.facebook?.found,  url: d.facebook?.url  || `https://www.facebook.com/search/top?q=${enc}`, detail: d.facebook?.name || d.name, color: "#1877f2" },
    { icon: "▶️",  label: "YouTube",   found: d.youtube?.found,   url: d.youtube?.url  || `https://www.youtube.com/@${slug}`,  detail: d.youtube?.name || slug,                               color: "#ff0000" },
    { icon: "💼", label: "LinkedIn",  found: null,               url: d.linkedinUrl   || `https://www.linkedin.com/search/results/people/?keywords=${enc}`, detail: "Rechercher sur LinkedIn", color: "#0a66c2" },
    { icon: "🎮", label: "Discord",   found: null,               url: `https://discord.com/users/${slug}`,                                                      detail: `Rechercher @${slug}`,     color: "#5865f2" },
  ];

  // Plateformes en liens directs uniquement (pas de scraping possible)
  const morePlatforms = [
    { icon: "👻", label: "Snapchat",  url: `https://www.snapchat.com/add/${slug}`,                     color: "#fffc00" },
    { icon: "🔴", label: "Twitch",    url: `https://www.twitch.tv/${slug}`,                            color: "#9146ff" },
    { icon: "📌", label: "Pinterest", url: `https://www.pinterest.fr/${slug}`,                         color: "#e60023" },
    { icon: "🧵", label: "Threads",   url: `https://www.threads.net/@${slug}`,                         color: "#ffffff" },
    { icon: "💬", label: "WhatsApp",  url: `https://wa.me/?phone=&text=${enc}`,                        color: "#25d366" },
    { icon: "🔵", label: "Telegram",  url: `https://t.me/${slug}`,                                     color: "#2ca5e0" },
    { icon: "📷", label: "BeReal",    url: `https://bere.al/${slug}`,                                  color: "#ffffff" },
    { icon: "🎵", label: "Spotify",   url: `https://open.spotify.com/search/${enc}`,                   color: "#1db954" },
    { icon: "💻", label: "GitHub",    url: d.github?.[0]?.html_url || `https://github.com/${slug}`,    color: "#ffffff" },
    { icon: "🌐", label: "Reddit",    url: d.reddit?.found ? `https://reddit.com/user/${d.reddit.name}` : `https://www.reddit.com/search/?q=${enc}&type=user`, color: "#ff4500" },
    { icon: "🎯", label: "Linktree",  url: `https://linktr.ee/${slug}`,                                color: "#43e55e" },
  ];

  // Photo de profil : priorité Instagram > TikTok > GitHub > YouTube
  const profilePhoto =
    (d.instagram?.found && d.instagram?.avatar) ? { src: d.instagram.avatar, source: "Instagram", color: "#e1306c" } :
    (d.tiktok?.found    && d.tiktok?.avatar)    ? { src: d.tiktok.avatar,    source: "TikTok",    color: "#ff0050" } :
    (d.github?.[0]?.avatar_url)                 ? { src: d.github[0].avatar_url, source: "GitHub", color: "#ffffff" } :
    (d.youtube?.found   && d.youtube?.avatar)   ? { src: d.youtube.avatar,   source: "YouTube",   color: "#ff0000" } :
    null;

  return (
    <>
      {/* Carte identité avec photo si trouvée */}
      {profilePhoto && (
        <div className="fade" style={{ marginBottom: 16 }}>
          <div style={{ background: "linear-gradient(135deg, #0d1117 0%, #161b22 100%)", border: "1px solid #30363d", borderRadius: 12, overflow: "hidden" }}>
            <div style={{ padding: "18px 24px", display: "flex", alignItems: "center", gap: 20 }}>
              <div style={{ position: "relative", flexShrink: 0 }}>
                <img
                  src={profilePhoto.src}
                  alt="Photo de profil"
                  style={{ width: 80, height: 80, borderRadius: "50%", border: `3px solid ${profilePhoto.color}55`, display: "block", objectFit: "cover" }}
                  onError={e => { e.target.style.display = "none"; e.target.parentNode.style.display = "none"; }}
                />
                <span style={{ position: "absolute", bottom: 2, right: 2, fontSize: 14, background: "#0d1117", borderRadius: "50%", lineHeight: 1 }}>
                  {profilePhoto.source === "Instagram" ? "📸" : profilePhoto.source === "TikTok" ? "🎵" : profilePhoto.source === "GitHub" ? "💻" : "▶️"}
                </span>
              </div>
              <div>
                <div style={{ fontFamily: "var(--sans)", fontWeight: 700, fontSize: 18, color: "var(--text)", marginBottom: 4 }}>{d.name}</div>
                <div style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--text3)", marginBottom: 8 }}>Photo récupérée via {profilePhoto.source}</div>
                <div style={{ display: "flex", gap: 6, flexWrap: "wrap" }}>
                  {d.instagram?.found  && <span style={{ padding: "2px 8px", borderRadius: 999, background: "#e1306c22", color: "#e1306c", border: "1px solid #e1306c44", fontSize: 11, fontFamily: "var(--mono)" }}>📸 Instagram</span>}
                  {d.tiktok?.found     && <span style={{ padding: "2px 8px", borderRadius: 999, background: "#ff005022", color: "#ff0050", border: "1px solid #ff005044", fontSize: 11, fontFamily: "var(--mono)" }}>🎵 TikTok</span>}
                  {d.facebook?.found   && <span style={{ padding: "2px 8px", borderRadius: 999, background: "#1877f222", color: "#1877f2", border: "1px solid #1877f244", fontSize: 11, fontFamily: "var(--mono)" }}>🔵 Facebook</span>}
                  {d.youtube?.found    && <span style={{ padding: "2px 8px", borderRadius: 999, background: "#ff000022", color: "#ff0000", border: "1px solid #ff000044", fontSize: 11, fontFamily: "var(--mono)" }}>▶️ YouTube</span>}
                  {d.twitter?.found    && <span style={{ padding: "2px 8px", borderRadius: 999, background: "#1d9bf022", color: "#1d9bf0", border: "1px solid #1d9bf044", fontSize: 11, fontFamily: "var(--mono)" }}>🐦 X</span>}
                  {d.github?.length > 0 && <span style={{ padding: "2px 8px", borderRadius: 999, background: "#ffffff11", color: "var(--text2)", border: "1px solid #ffffff22", fontSize: 11, fontFamily: "var(--mono)" }}>💻 GitHub</span>}
                </div>
              </div>
            </div>
          </div>
        </div>
      )}

      {/* Bloc réseaux principaux */}
      <div className={profilePhoto ? "fade2" : "fade"} style={{ marginBottom: 16 }}>
        <SocialProfileBlock platforms={socialPlatforms} summary="Instagram • TikTok • X • Facebook • YouTube • LinkedIn • Discord" />
      </div>

      {/* Autres réseaux */}
      <div className="fade2" style={{ marginBottom: 20 }}>
        <div style={{ background: "linear-gradient(135deg, #0d1117 0%, #161b22 100%)", border: "1px solid #30363d", borderRadius: 12, overflow: "hidden" }}>
          <div style={{ padding: "14px 24px", borderBottom: "1px solid #30363d" }}>
            <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "#58a6ff", letterSpacing: 3, textTransform: "uppercase" }}>Plus de réseaux sociaux</div>
          </div>
          <div style={{ padding: "12px 24px", display: "flex", flexWrap: "wrap", gap: 8 }}>
            {morePlatforms.map((p, i) => (
              <a key={i} href={p.url} target="_blank" rel="noopener noreferrer"
                style={{ display: "inline-flex", alignItems: "center", gap: 6, padding: "7px 14px", borderRadius: 8, background: "#ffffff08", border: "1px solid #ffffff15", color: "var(--text)", fontFamily: "var(--sans)", fontWeight: 500, fontSize: 12, textDecoration: "none", transition: "all .15s" }}
                onMouseEnter={e => { e.currentTarget.style.background = p.color + "22"; e.currentTarget.style.borderColor = p.color + "55"; e.currentTarget.style.color = p.color; }}
                onMouseLeave={e => { e.currentTarget.style.background = "#ffffff08"; e.currentTarget.style.borderColor = "#ffffff15"; e.currentTarget.style.color = "var(--text)"; }}
              >
                {p.icon} {p.label}
              </a>
            ))}
          </div>
          <div style={{ padding: "8px 24px", borderTop: "1px solid #30363d", textAlign: "center" }}>
            <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text3)" }}>Liens de recherche directs — Données publiques uniquement</span>
          </div>
        </div>
      </div>

      {/* Détails TikTok */}
      {d.tiktok?.found && (
        <Section icon="🎵" title="TikTok — Détails" delay="2">
          <TikTokCard d={d.tiktok} delay="" />
        </Section>
      )}

      {/* Détails Instagram */}
      {d.instagram?.found && (
        <Section icon="📸" title="Instagram — Détails" delay="3">
          <InstagramCard d={d.instagram} delay="" />
        </Section>
      )}

      {/* Détails Facebook */}
      {d.facebook?.found && (
        <FacebookCard d={d.facebook} delay="3" />
      )}

      {/* Entreprises */}
      {d.companies?.length > 0 && (
        <Section icon="👔" title={`Dirigeant(s) d'entreprise (${d.companies.length})`} delay="4">
          {d.companies.map((c, i) => (
            <Card key={i}>
              <div style={{ fontWeight: 700, fontSize: 15, marginBottom: 8 }}>{c.nom_complet}</div>
              <Row k="SIREN" v={c.siren} mono />
              <Row k="Activité" v={c.libelle_activite_principale_entreprise} />
              <Row k="Statut" v={c.etat_administratif === "A" ? "✅ Active" : "❌ Fermée"} />
              <Row k="Ville" v={c.siege?.libelle_commune} />
              {c.dirigeants?.filter(dir =>
                d.name.toLowerCase().split(" ").some(part =>
                  (dir.nom||"").toLowerCase().includes(part) || (dir.prenom||"").toLowerCase().includes(part)
                )
              ).map((dir, j) => (
                <div key={j} style={{ marginTop: 6 }}><Badge color="var(--green)">👤 {dir.prenom} {dir.nom} — {dir.qualite}</Badge></div>
              ))}
              <div style={{ marginTop: 8 }}>
                <Link href={`https://annuaire-entreprises.data.gouv.fr/entreprise/${c.siren}`} label="Fiche officielle" />
                <Link href={`https://www.pappers.fr/entreprise/${c.siren}`} label="Pappers" />
              </div>
            </Card>
          ))}
        </Section>
      )}

      {/* GitHub */}
      {d.github?.length > 0 && (
        <Section icon="💻" title={`GitHub (${d.github.length} profil(s))`} delay="4">
          {d.github.map((u, i) => (
            <Card key={i} style={{ display: "flex", gap: 14 }}>
              <img src={u.avatar_url} alt="" style={{ width: 56, height: 56, borderRadius: 6 }} />
              <div>
                <Row k="Login" v={u.login} mono />
                <Row k="Nom" v={u.name} />
                <Row k="Bio" v={u.bio} />
                <Row k="Localisation" v={u.location} />
                <Row k="Email" v={u.email} />
                <Link href={u.html_url} label="Voir le profil" />
              </div>
            </Card>
          ))}
        </Section>
      )}

      {!d.companies?.length && !d.github?.length && !d.tiktok?.found && !d.facebook?.found && !d.instagram?.found && (
        <Card><div style={{ color: "var(--text2)", fontFamily: "var(--mono)", fontSize: 12 }}>Aucun résultat trouvé dans les sources publiques pour ce nom.</div></Card>
      )}
    </>
  );
}

// ─── Config modules ───────────────────────────────────────────────────────────
const MODS = [
  { id:"ip",       icon:"📡", label:"Adresse IP",     ph:"81.122.66.11",              hint:"3 sources · Shodan · Carte" },
  { id:"domain",   icon:"🌐", label:"Domaine",        ph:"example.com",          hint:"DNS · SSL · Sous-domaines · Wayback" },
  { id:"email",    icon:"✉️",  label:"Email",          ph:"cible@exemple.com",    hint:"Gravatar · MX · SPF · DMARC" },
  { id:"username", icon:"👤", label:"Pseudo",         ph:"johndoe",              hint:"GitHub · Reddit · HN · YouTube · TikTok · Instagram · X" },
  { id:"company",  icon:"🏢", label:"Entreprise",     ph:"Renault SA",           hint:"SIREN · Dirigeants · Statut légal (FR)" },
  { id:"phone",    icon:"📞", label:"Téléphone",      ph:"+33 6 12 34 56 78",   hint:"Pays · Opérateur · Type de ligne" },
  { id:"person",   icon:"🔎", label:"Nom / Prénom",   ph:"Jean Dupont",          hint:"Dirigeants FR · GitHub · YouTube · TikTok · Instagram · X" },
  { id:"discord",  icon:"💬", label:"Discord ID",     ph:"123456789012345678",   hint:"Profil · Serveurs · Avatar · Bannière" }
];

async function execScan(id, q) {
  switch(id) {
    case "ip": return scanIP(q);
    case "domain": return scanDomain(q);
    case "email": return scanEmail(q);
    case "username": return scanUsername(q);
    case "company": return scanCompany(q);
    case "phone": return scanPhone(q);
    case "person": return scanPerson(q);
    case "discord": return scanDiscordID(q);
  }
}

function renderResult(id, data) {
  switch(id) {
    case "ip": return <IPResult d={data} />;
    case "domain": return <DomainResult d={data} />;
    case "email": return <EmailResult d={data} />;
    case "username": return <UsernameResult d={data} />;
    case "company": return <CompanyResult d={data} />;
    case "phone": return <PhoneResult d={data} />;
    case "person": return <PersonResult d={data} />;
    case "discord": return <DiscordResult d={data} />;
  }
}

// ─── App ──────────────────────────────────────────────────────────────────────
export default function App() {
  injectCSS();
  const [mod, setMod] = useState("ip");
  const [q, setQ] = useState("");
  const [loading, setLoading] = useState(false);
  const [result, setResult] = useState(null);
  const [err, setErr] = useState(null);
  const [history, setHistory] = useState([]);

  const active = MODS.find(m => m.id === mod);

  async function scan() {
    if (!q.trim() || loading) return;
    setLoading(true); setResult(null); setErr(null);
    try {
      const data = await execScan(mod, q.trim());
      setResult(data);
      setHistory(h => [{ mod, q: q.trim() }, ...h].slice(0, 12));
    } catch (e) { setErr(e.message); }
    finally { setLoading(false); }
  }

  return (
    <div style={{ display: "flex", height: "100vh", overflow: "hidden", background: "var(--bg)" }}>
      <aside style={{ width: 250, borderRight: "1px solid var(--border)", display: "flex", flexDirection: "column", background: "var(--bg)", flexShrink: 0 }}>
        <div style={{ padding: "18px 20px", borderBottom: "1px solid var(--border)" }}>
          <div style={{ display: "flex", alignItems: "center", gap: 10 }}>
            <div style={{ width: 8, height: 8, borderRadius: "50%", background: "var(--green)", boxShadow: "0 0 6px var(--green)", animation: "pulse 2s infinite" }} />
            <span style={{ fontFamily: "var(--sans)", fontWeight: 700, fontSize: 16, letterSpacing: -0.3 }}>303 Searcher</span>
          </div>
          <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text2)", marginTop: 3, letterSpacing: 1 }}>OSINT PLATFORM</div>
        </div>
        <div style={{ padding: "12px 10px", flex: 1, overflowY: "auto" }}>
          <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text3)", letterSpacing: 2, padding: "0 10px", marginBottom: 6 }}>MODULES</div>
          {MODS.map(m => (
            <button key={m.id} onClick={() => { setMod(m.id); setResult(null); setQ(""); }}
              style={{ width: "100%", display: "flex", gap: 10, alignItems: "center", padding: "9px 10px", borderRadius: 6, border: "none", cursor: "pointer", marginBottom: 1, background: mod === m.id ? "var(--bg3)" : "transparent", color: mod === m.id ? "var(--text)" : "var(--text2)", transition: "all .15s", textAlign: "left" }}
              onMouseEnter={e => { if (mod !== m.id) e.currentTarget.style.background = "var(--bg2)"; }}
              onMouseLeave={e => { if (mod !== m.id) e.currentTarget.style.background = "transparent"; }}
            >
              <span style={{ fontSize: 15 }}>{m.icon}</span>
              <div>
                <div style={{ fontFamily: "var(--sans)", fontWeight: 500, fontSize: 13 }}>{m.label}</div>
                <div style={{ fontFamily: "var(--mono)", fontSize: 9, color: "var(--text3)", marginTop: 1, lineHeight: 1.4 }}>{m.hint}</div>
              </div>
              {mod === m.id && <div style={{ marginLeft: "auto", width: 3, height: 20, background: "var(--blue)", borderRadius: 2 }} />}
            </button>
          ))}
        </div>
        {history.length > 0 && (
          <div style={{ borderTop: "1px solid var(--border)", padding: "10px" }}>
            <div style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text3)", letterSpacing: 2, padding: "0 10px", marginBottom: 6 }}>HISTORIQUE</div>
            {history.slice(0, 6).map((h, i) => (
              <button key={i} onClick={() => { setMod(h.mod); setQ(h.q); setResult(null); }}
                style={{ width: "100%", display: "flex", gap: 8, padding: "5px 10px", border: "none", background: "transparent", cursor: "pointer", borderRadius: 4, alignItems: "center" }}>
                <span style={{ fontSize: 11 }}>{MODS.find(m => m.id === h.mod)?.icon}</span>
                <span style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--text2)", overflow: "hidden", textOverflow: "ellipsis", whiteSpace: "nowrap" }}>{h.q}</span>
              </button>
            ))}
          </div>
        )}
      </aside>

      <div style={{ flex: 1, display: "flex", flexDirection: "column", overflow: "hidden" }}>
        <div style={{ borderBottom: "1px solid var(--border)", padding: "14px 24px", background: "var(--bg2)", flexShrink: 0 }}>
          <div style={{ display: "flex", gap: 10 }}>
            <div style={{ display: "flex", alignItems: "center", gap: 10, background: "var(--bg3)", border: "1px solid var(--border)", borderRadius: 8, padding: "0 14px", flex: 1 }}>
              <span style={{ fontSize: 16 }}>{active.icon}</span>
              <input value={q} onChange={e => setQ(e.target.value)} onKeyDown={e => e.key === "Enter" && scan()}
                placeholder={active.ph}
                style={{ flex: 1, background: "transparent", border: "none", outline: "none", fontFamily: "var(--mono)", fontSize: 14, color: "var(--text)", padding: "11px 0" }}
              />
            </div>
            <button onClick={scan} disabled={loading || !q.trim()} style={{
              padding: "0 28px", background: loading ? "var(--bg3)" : "var(--blue)", color: loading ? "var(--text2)" : "#0d1117",
              border: "none", borderRadius: 8, fontFamily: "var(--sans)", fontWeight: 600, fontSize: 14, cursor: loading ? "wait" : "pointer",
              display: "flex", alignItems: "center", gap: 8, transition: "all .2s",
            }}>
              {loading
                ? <><div style={{ width: 14, height: 14, border: "2px solid var(--text2)", borderTopColor: "transparent", borderRadius: "50%", animation: "spin .7s linear infinite" }} />Scan...</>
                : <>🔍 Scanner</>
              }
            </button>
          </div>
          <div style={{ marginTop: 6, fontFamily: "var(--mono)", fontSize: 10, color: "var(--text3)" }}>
            {active.hint} · Sources publiques uniquement · Appuyez sur Entrée pour lancer
          </div>
        </div>

        <div style={{ flex: 1, overflowY: "auto", padding: "20px 24px" }}>
          {!loading && !result && !err && (
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", height: "calc(100% - 40px)", gap: 14, opacity: 0.4 }}>
              <div style={{ fontSize: 48 }}>{active.icon}</div>
              <div style={{ fontFamily: "var(--sans)", fontWeight: 600, fontSize: 18, color: "var(--text)" }}>Prêt à scanner</div>
              <div style={{ fontFamily: "var(--mono)", fontSize: 12, color: "var(--text2)", textAlign: "center", lineHeight: 1.8 }}>
                Entrez une cible dans la barre de recherche ci-dessus<br />
                {active.hint}
              </div>
            </div>
          )}
          {loading && (
            <div style={{ display: "flex", flexDirection: "column", alignItems: "center", justifyContent: "center", height: "calc(100% - 40px)", gap: 16 }}>
              <div style={{ width: 36, height: 36, border: "3px solid var(--border2)", borderTopColor: "var(--blue)", borderRadius: "50%", animation: "spin .8s linear infinite" }} />
              <div style={{ fontFamily: "var(--sans)", fontWeight: 500, fontSize: 15, color: "var(--text)" }}>Analyse en cours...</div>
              <div style={{ fontFamily: "var(--mono)", fontSize: 11, color: "var(--text2)" }}>Interrogation de {active.hint.split("·").length} sources</div>
            </div>
          )}
          {err && !loading && (
            <div style={{ background: "#f8514911", border: "1px solid #f8514944", borderRadius: 8, padding: "14px 18px", fontFamily: "var(--mono)", fontSize: 13, color: "var(--red)" }}>
              ⚠️ Erreur : {err}
            </div>
          )}
          {!loading && result && renderResult(mod, result)}
        </div>

        <div style={{ borderTop: "1px solid var(--border)", padding: "8px 24px", display: "flex", justifyContent: "space-between", background: "var(--bg2)", flexShrink: 0 }}>
          <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text3)" }}>
            ip-api · Shodan · Cloudflare DoH · crt.sh · Wayback · GitHub · Reddit · HN · GitLab · Keybase · Dev.to · NPM · Gravatar · Sirene · YouTube · X · TikTok · Instagram
          </span>
          <span style={{ fontFamily: "var(--mono)", fontSize: 10, color: "var(--text3)" }}>⚖️ Données publiques uniquement</span>
        </div>
      </div>
    </div>
  );
}

// ─── Discord ──────────────────────────────────────────────────────────────────
async function scanDiscordID(discordID) {
  const out = { discordID, userInfo: null, source: null };

  function snowflakeToDate(id) {
    try { return new Date((BigInt(id) >> 22n) + 1420070400000n).toISOString(); } catch { return null; }
  }
  function buildAvatar(id, hash) {
    if (!hash) return `https://cdn.discordapp.com/embed/avatars/${Number(BigInt(id) % 6n)}.png`;
    return `https://cdn.discordapp.com/avatars/${id}/${hash}.${hash.startsWith('a_') ? 'gif' : 'png'}?size=256`;
  }
  function buildBanner(id, hash) {
    if (!hash) return null;
    return `https://cdn.discordapp.com/banners/${id}/${hash}.${hash.startsWith('a_') ? 'gif' : 'png'}?size=600`;
  }
  function parseColor(val) {
    if (!val && val !== 0) return null;
    const n = typeof val === 'number' ? val : parseInt(val);
    return '#' + n.toString(16).padStart(6, '0');
  }
  function mapData(data, id) {
    const resolvedId = data.id || id;
    const created = snowflakeToDate(resolvedId);
    const createdMs = created ? new Date(created).getTime() : null;
    const ageDays = createdMs ? Math.floor((Date.now() - createdMs) / 86400000) : null;
    let clan = data.clan || data.primary_guild || data.primaryGuild || null;
    if (typeof clan === 'string') { try { clan = JSON.parse(clan); } catch { } }
    let avatarDeco = data.avatar_decoration_data || data.avatarDecoration || null;
    return {
      id: resolvedId,
      username: data.username || 'Inconnu',
      globalName: data.global_name || data.globalName || null,
      discriminator: data.discriminator || '0',
      avatar: buildAvatar(resolvedId, data.avatar),
      banner: buildBanner(resolvedId, data.banner),
      accentColor: (data.accent_color !== undefined && data.accent_color !== null) ? parseColor(data.accent_color) : (data.accentColor || null),
      bannerColor: data.banner_color || data.bannerColor || null,
      verified: data.verified || false,
      bot: data.bot || false,
      created, ageDays,
      ageYears: ageDays ? (ageDays / 365).toFixed(1) : null,
      premium: (data.premium_type || data.premiumType || 0) > 0,
      premiumType: data.premium_type || data.premiumType || 0,
      publicFlags: data.public_flags || data.publicFlags || 0,
      flags: data.flags || 0,
      clan, primaryGuild: clan, avatarDecoration: avatarDeco,
    };
  }

  // Essaie une URL via plusieurs proxies CORS
  async function tryProxies(apiUrl, timeout = 10000) {
    const proxies = [
      () => fetch(`https://api.allorigins.win/get?url=${encodeURIComponent(apiUrl)}`, { signal: AbortSignal.timeout(timeout) })
            .then(r => r.ok ? r.json().then(w => w.contents) : null),
      () => fetch(`https://corsproxy.io/?${encodeURIComponent(apiUrl)}`, { signal: AbortSignal.timeout(timeout) })
            .then(r => r.ok ? r.text() : null),
      () => fetch(`https://api.codetabs.com/v1/proxy?quest=${encodeURIComponent(apiUrl)}`, { signal: AbortSignal.timeout(timeout) })
            .then(r => r.ok ? r.text() : null),
    ];
    for (const p of proxies) {
      try {
        const text = await p();
        if (text && text.length > 10) return text;
      } catch { }
    }
    return null;
  }

  // ── Source 1 : japi.rest — proxy Discord public, CORS OK ──────────────────
  try {
    const r = await fetch(`https://japi.rest/discord/v1/user/${discordID}`, { signal: AbortSignal.timeout(10000) });
    if (r.ok) {
      const json = await r.json();
      const data = json?.data?.user || json?.data || json;
      if (data && (data.username || data.id)) {
        out.userInfo = mapData(data, discordID);
        out.source = 'japi.rest';
        return out;
      }
    }
  } catch { }

  // ── Source 2 : discord.id API directe (parfois accessible) ────────────────
  try {
    const r = await fetch(`https://discord.id/api/v9/users/${discordID}`, { signal: AbortSignal.timeout(7000) });
    if (r.ok) {
      const data = await r.json();
      if (data && (data.username || data.id)) {
        out.userInfo = mapData(data, discordID);
        out.source = 'discord.id';
        return out;
      }
    }
  } catch { }

  // ── Source 3 : discordlookup.mesalytic.moe ────────────────────────────────
  try {
    const r = await fetch(`https://discordlookup.mesalytic.moe/v1/user/${discordID}`, { signal: AbortSignal.timeout(8000) });
    if (r.ok) {
      const data = await r.json();
      if (data && (data.username || data.id)) {
        const mapped = {
          id: data.id,
          username: data.username,
          global_name: data.global_name,
          discriminator: data.legacy_username ? data.legacy_username.split('#')[1] : '0',
          avatar: data.avatar?.id,
          banner: data.banner?.id,
          accent_color: data.accent_color,
          banner_color: data.banner_color,
          public_flags: data.public_flags,
          flags: data.flags,
          bot: data.bot,
          clan: data.clan,
          avatar_decoration_data: data.avatar_decoration,
        };
        out.userInfo = mapData(mapped, discordID);
        out.source = 'discordlookup.app';
        return out;
      }
    }
  } catch { }

  // ── Source 4 : discorder.tools API via proxies ────────────────────────────
  try {
    const text = await tryProxies(`https://discorder.tools/api/user/${discordID}`);
    if (text) {
      const data = JSON.parse(text);
      if (data && (data.username || data.id)) {
        out.userInfo = mapData(data, discordID);
        out.source = 'discorder.tools';
        return out;
      }
    }
  } catch { }

  // ── Source 5 : discord.id via proxies ────────────────────────────────────
  try {
    const text = await tryProxies(`https://discord.id/api/v9/users/${discordID}`);
    if (text) {
      const data = JSON.parse(text);
      if (data && (data.username || data.id)) {
        out.userInfo = mapData(data, discordID);
        out.source = 'discord.id (proxy)';
        return out;
      }
    }
  } catch { }

  // ── Source 6 : scrape HTML discorder.tools ────────────────────────────────
  try {
    const html = await tryProxies(`https://discorder.tools/discord-id-lookup/?id=${discordID}`, 13000);
    if (html) {
      const uName = html.match(/"username"\s*:\s*"([^"]+)"/)?.[1];
      const gName = html.match(/"global_name"\s*:\s*"([^"]+)"/)?.[1];
      const avatarCDN = html.match(/cdn\.discordapp\.com\/avatars\/(\d+)\/([a-zA-Z0-9_]+)\.(png|gif|webp)/);
      const bannerCDN = html.match(/cdn\.discordapp\.com\/banners\/(\d+)\/([a-zA-Z0-9_]+)\.(png|gif|webp)/);
      const accentMatch = html.match(/"accent_color"\s*:\s*(\d+)/)?.[1];
      const bannerColorMatch = html.match(/"banner_color"\s*:\s*"(#?[0-9a-fA-F]+)"/)?.[1];
      const idBlocks = [...html.matchAll(/"id"\s*:\s*"(\d{17,20})"/g)];
      if (uName || avatarCDN) {
        const resolvedId = idBlocks[0]?.[1] || discordID;
        const created = snowflakeToDate(resolvedId);
        const createdMs = created ? new Date(created).getTime() : null;
        const ageDays = createdMs ? Math.floor((Date.now() - createdMs) / 86400000) : null;
        out.userInfo = {
          id: resolvedId, username: uName || 'Inconnu', globalName: gName || null,
          discriminator: '0',
          avatar: avatarCDN ? `https://cdn.discordapp.com/avatars/${avatarCDN[1]}/${avatarCDN[2]}.${avatarCDN[3]}?size=256` : buildAvatar(resolvedId, null),
          banner: bannerCDN ? `https://cdn.discordapp.com/banners/${bannerCDN[1]}/${bannerCDN[2]}.${bannerCDN[3]}?size=600` : null,
          accentColor: accentMatch ? parseColor(parseInt(accentMatch)) : null,
          bannerColor: bannerColorMatch || null,
          verified: false, bot: false, created, ageDays,
          ageYears: ageDays ? (ageDays / 365).toFixed(1) : null,
          premium: false, premiumType: 0, publicFlags: 0, flags: 0,
          clan: null, primaryGuild: null, avatarDecoration: null,
        };
        out.source = 'discorder.tools (scrape)';
        return out;
      }
    }
  } catch { }

  // ── Fallback snowflake uniquement ─────────────────────────────────────────
  const created = snowflakeToDate(discordID);
  const ageDays = created ? Math.floor((Date.now() - new Date(created).getTime()) / 86400000) : null;
  out.userInfo = {
    id: discordID, username: 'Inconnu', globalName: null, discriminator: '0',
    avatar: buildAvatar(discordID, null), banner: null, accentColor: null,
    bannerColor: null, verified: false, bot: false, created, ageDays,
    ageYears: ageDays ? (ageDays / 365).toFixed(1) : null,
    premium: false, premiumType: 0, publicFlags: 0, flags: 0,
    clan: null, primaryGuild: null, avatarDecoration: null,
  };
  return out;
}


function DiscordResult({ d }) {
  const u = d.userInfo || {};
  const isNewSystem = !u.discriminator || u.discriminator === '0';
  const tag = isNewSystem ? `@${u.username}` : `${u.username}#${u.discriminator}`;
  const bannerBg = u.banner
    ? `url(${u.banner}) center/cover no-repeat`
    : u.bannerColor ? u.bannerColor
    : u.accentColor ? `linear-gradient(135deg, ${u.accentColor}99, ${u.accentColor}33)`
    : 'linear-gradient(135deg, #5865f288, #5865f233)';
  const createdDate = u.created ? new Date(u.created).toLocaleDateString('fr-FR', { day: '2-digit', month: 'long', year: 'numeric', hour: '2-digit', minute: '2-digit' }) : null;

  // Badges Discord publics (public_flags)
  const FLAGS = {
    1: { label: 'Staff Discord', icon: '🛡️' },
    2: { label: 'Partner', icon: '🤝' },
    4: { label: 'HypeSquad Events', icon: '🎉' },
    8: { label: 'Bug Hunter Lvl 1', icon: '🐛' },
    64: { label: 'HypeSquad Bravery', icon: '🏠' },
    128: { label: 'HypeSquad Brilliance', icon: '💎' },
    256: { label: 'HypeSquad Balance', icon: '⚖️' },
    512: { label: 'Early Supporter', icon: '🌟' },
    16384: { label: 'Bug Hunter Lvl 2', icon: '🐞' },
    131072: { label: 'Verified Bot Dev', icon: '✅' },
    4194304: { label: 'Active Developer', icon: '💻' },
  };
  const badges = Object.entries(FLAGS).filter(([flag]) => (u.publicFlags & Number(flag)) !== 0).map(([, v]) => v);

  return (
    <div className="fade" style={{ marginBottom: 20 }}>
      <div style={{ background: '#161b22', border: '1px solid #30363d', borderRadius: 12, overflow: 'hidden' }}>

        {/* Bannière */}
        <div style={{ height: 120, background: bannerBg, position: 'relative', flexShrink: 0 }}>
          {/* Avatar */}
          <div style={{ position: 'absolute', bottom: -44, left: 20 }}>
            <img src={u.avatar} alt="Avatar"
              style={{ width: 88, height: 88, borderRadius: '50%', border: '5px solid #161b22', background: '#36393f', display: 'block' }}
              onError={e => { e.target.src = 'https://cdn.discordapp.com/embed/avatars/0.png'; }}
            />
          </div>
          {/* Badges en haut à droite */}
          {badges.length > 0 && (
            <div style={{ position: 'absolute', top: 10, right: 14, display: 'flex', gap: 4 }}>
              {badges.map((b, i) => (
                <span key={i} title={b.label} style={{ fontSize: 18, cursor: 'default' }}>{b.icon}</span>
              ))}
            </div>
          )}
        </div>

        {/* Infos profil */}
        <div style={{ padding: '52px 20px 16px' }}>
          {/* Nom + tag */}
          <div style={{ marginBottom: 12 }}>
            {u.globalName && (
              <div style={{ fontFamily: 'var(--sans)', fontWeight: 700, fontSize: 22, color: 'var(--text)', display: 'flex', alignItems: 'center', gap: 8 }}>
                {u.globalName}
                {u.bot && <span style={{ fontSize: 11, padding: '2px 8px', borderRadius: 4, background: '#5865f233', color: '#5865f2', border: '1px solid #5865f255' }}>BOT</span>}
                {u.premium && <span style={{ fontSize: 11, padding: '2px 8px', borderRadius: 4, background: '#ff73fa22', color: '#ff73fa', border: '1px solid #ff73fa44' }}>✨ Nitro</span>}
              </div>
            )}
            <div style={{ fontFamily: 'var(--mono)', fontSize: 14, color: '#8b949e', marginTop: 2 }}>{tag}</div>
            <div style={{ fontFamily: 'var(--mono)', fontSize: 12, color: '#484f58', marginTop: 2 }}>ID: {u.id}</div>
          </div>

          {/* Séparateur */}
          <div style={{ borderTop: '1px solid #30363d', marginBottom: 14 }} />

          {/* Badges texte si aucun flag */}
          {badges.length === 0 && (
            <div style={{ display: 'flex', gap: 6, marginBottom: 12 }}>
              <span style={{ fontFamily: 'var(--mono)', fontSize: 11, padding: '3px 10px', borderRadius: 999, background: '#ffffff0a', color: '#484f58', border: '1px solid #30363d' }}>NO BADGES</span>
              <span style={{ fontFamily: 'var(--mono)', fontSize: 11, padding: '3px 10px', borderRadius: 999, background: '#ffffff0a', color: '#484f58', border: '1px solid #30363d' }}>NO PUBLIC BADGES</span>
            </div>
          )}

          {/* Account Creation */}
          <div style={{ marginBottom: 14 }}>
            <div style={{ fontFamily: 'var(--sans)', fontWeight: 600, fontSize: 13, color: 'var(--text)', marginBottom: 8 }}>Account Creation</div>
            {createdDate && <IPInfoRow icon="📅" label="Created on" value={createdDate} />}
            {u.ageDays && <IPInfoRow icon="⏳" label="Account age" value={`${u.ageYears} years (${u.ageDays} days)`} />}
          </div>

          <div style={{ borderTop: '1px solid #30363d', marginBottom: 14 }} />

          {/* Other Info */}
          <div>
            <div style={{ fontFamily: 'var(--sans)', fontWeight: 600, fontSize: 13, color: 'var(--text)', marginBottom: 8 }}>Other Info</div>
            {u.accentColor && (
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 0', borderBottom: '1px solid #ffffff08' }}>
                <span style={{ display: 'flex', alignItems: 'center', gap: 10, fontFamily: 'var(--sans)', fontSize: 13, color: 'var(--text2)' }}>
                  <span>🎨</span> Accent Color
                </span>
                <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ width: 20, height: 20, borderRadius: 4, background: u.accentColor, border: '1px solid #ffffff22', display: 'inline-block' }} />
                  <span style={{ fontFamily: 'var(--mono)', fontSize: 13, color: '#58c8ff' }}>{u.accentColor}</span>
                </span>
              </div>
            )}
            {u.bannerColor && (
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '8px 0', borderBottom: '1px solid #ffffff08' }}>
                <span style={{ display: 'flex', alignItems: 'center', gap: 10, fontFamily: 'var(--sans)', fontSize: 13, color: 'var(--text2)' }}>
                  <span>🖼️</span> Banner Color
                </span>
                <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ width: 20, height: 20, borderRadius: 4, background: u.bannerColor, border: '1px solid #ffffff22', display: 'inline-block' }} />
                  <span style={{ fontFamily: 'var(--mono)', fontSize: 13, color: '#58c8ff' }}>{u.bannerColor}</span>
                </span>
              </div>
            )}
            {(u.primaryGuild || u.clan) && (() => {
              const g = u.primaryGuild || u.clan;
              const parsed = typeof g === 'string' ? (() => { try { return JSON.parse(g); } catch { return null; } })() : g;
              return (
                <div style={{ padding: '8px 0', borderBottom: '1px solid #ffffff08' }}>
                  <span style={{ display: 'flex', alignItems: 'center', gap: 10, fontFamily: 'var(--sans)', fontSize: 13, color: 'var(--text2)', marginBottom: 4 }}>
                    <span>🏰</span> Primary Guild / Clan
                  </span>
                  {parsed ? (
                    <div style={{ fontFamily: 'var(--mono)', fontSize: 11, color: '#58c8ff', marginLeft: 26 }}>
                      {parsed.tag && <span style={{ marginRight: 8, padding: '1px 6px', background: '#58a6ff22', borderRadius: 4, border: '1px solid #58a6ff33' }}>Tag: {parsed.tag}</span>}
                      {parsed.identity_guild_id && <span style={{ color: 'var(--text3)' }}>ID: {parsed.identity_guild_id}</span>}
                    </div>
                  ) : (
                    <div style={{ fontFamily: 'var(--mono)', fontSize: 11, color: '#58c8ff', marginLeft: 26 }}>{String(g)}</div>
                  )}
                </div>
              );
            })()}
            {u.avatarDecoration && (
              <div style={{ padding: '8px 0', borderBottom: '1px solid #ffffff08' }}>
                <span style={{ display: 'flex', alignItems: 'center', gap: 10, fontFamily: 'var(--sans)', fontSize: 13, color: 'var(--text2)', marginBottom: 6 }}>
                  <span>✨</span> Avatar Decoration
                </span>
                <div style={{ marginLeft: 26, fontFamily: 'var(--mono)', fontSize: 11, color: 'var(--text3)' }}>
                  {u.avatarDecoration.asset && <div>Asset: {u.avatarDecoration.asset}</div>}
                  {u.avatarDecoration.sku_id && <div>SKU ID: {u.avatarDecoration.sku_id}</div>}
                </div>
              </div>
            )}
          </div>

          {/* Liens */}
          <div style={{ marginTop: 16, display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <a href={`https://discord.com/users/${d.discordID}`} target="_blank" rel="noopener noreferrer"
              style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '6px 14px', borderRadius: 6, background: '#5865f222', border: '1px solid #5865f244', color: '#5865f2', fontFamily: 'var(--mono)', fontSize: 11, textDecoration: 'none' }}>
              💬 Profil Discord ↗
            </a>
            <a href={`https://discorder.tools/discord-id-lookup/?id=${d.discordID}`} target="_blank" rel="noopener noreferrer"
              style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '6px 14px', borderRadius: 6, background: '#58a6ff22', border: '1px solid #58a6ff44', color: '#58c8ff', fontFamily: 'var(--mono)', fontSize: 11, textDecoration: 'none' }}>
              🔍 Discorder.tools ↗
            </a>
          </div>
          {d.source && (
            <div style={{ marginTop: 10, fontFamily: 'var(--mono)', fontSize: 10, color: 'var(--text3)', textAlign: 'center' }}>
              Source : {d.source}
            </div>
          )}
        </div>
      </div>
    </div>
  );
}

function DiscordResultFull({ d }) {
  const u = d.userInfo;
  const isNewSystem = !u.discriminator || u.discriminator === '0';
  const displayTag = isNewSystem ? `@${u.username}` : `${u.username}#${u.discriminator}`;
  const createdDate = u.created ? new Date(u.created).toLocaleDateString('fr-FR', { day: '2-digit', month: 'long', year: 'numeric' }) : null;
  const bannerColor = u.accentColor || '#5865f2';

  return (
    <>
      <div className="fade" style={{ marginBottom: 20 }}>
        <div style={{ background: 'linear-gradient(135deg, #0d1117 0%, #161b22 100%)', border: '1px solid #30363d', borderRadius: 12, overflow: 'hidden' }}>

          {/* Bannière */}
          <div style={{
            height: 100,
            background: u.banner ? `url(${u.banner}) center/cover no-repeat` : `linear-gradient(135deg, ${bannerColor}88, ${bannerColor}33)`,
            position: 'relative',
          }}>
            {/* Avatar par-dessus la bannière */}
            <div style={{ position: 'absolute', bottom: -36, left: 24 }}>
              <img
                src={u.avatar || `https://cdn.discordapp.com/embed/avatars/0.png`}
                alt="Avatar"
                style={{ width: 72, height: 72, borderRadius: '50%', border: '4px solid #0d1117', background: '#36393f', display: 'block' }}
                onError={e => { e.target.src = 'https://cdn.discordapp.com/embed/avatars/0.png'; }}
              />
            </div>
          </div>

          {/* Infos profil */}
          <div style={{ padding: '44px 24px 20px' }}>
            <div style={{ marginBottom: 16 }}>
              {u.globalName && (
                <div style={{ fontFamily: 'var(--sans)', fontWeight: 700, fontSize: 20, color: 'var(--text)', lineHeight: 1.2 }}>
                  {u.globalName}
                  {u.bot && <span style={{ marginLeft: 8, fontSize: 11, padding: '2px 8px', borderRadius: 4, background: '#5865f244', color: '#5865f2', border: '1px solid #5865f266', verticalAlign: 'middle' }}>BOT</span>}
                  {u.premium && <span style={{ marginLeft: 8, fontSize: 11, padding: '2px 8px', borderRadius: 4, background: '#ff73fa22', color: '#ff73fa', border: '1px solid #ff73fa44', verticalAlign: 'middle' }}>✨ Nitro</span>}
                </div>
              )}
              <div style={{ fontFamily: 'var(--mono)', fontSize: 14, color: '#8b949e', marginTop: u.globalName ? 2 : 0 }}>
                {displayTag}
              </div>
            </div>

            {/* Ligne séparatrice */}
            <div style={{ borderTop: '1px solid #30363d', margin: '0 0 12px' }} />

            <IPInfoRow icon="🔢" label="ID Discord" value={u.id} mono />
            {u.globalName && <IPInfoRow icon="✏️" label="Nom d'affichage" value={u.globalName} />}
            <IPInfoRow icon="👤" label="Nom d'utilisateur" value={displayTag} mono />
            {createdDate && <IPInfoRow icon="📅" label="Compte créé le" value={createdDate} />}
            {u.accentColor && (
              <div style={{ display: 'flex', justifyContent: 'space-between', alignItems: 'center', padding: '10px 0', borderBottom: '1px solid #ffffff08' }}>
                <span style={{ display: 'flex', alignItems: 'center', gap: 10, fontFamily: 'var(--sans)', fontSize: 13, color: 'var(--text2)' }}>
                  <span style={{ fontSize: 16 }}>🎨</span>
                  Couleur de profil
                </span>
                <span style={{ display: 'flex', alignItems: 'center', gap: 8 }}>
                  <span style={{ width: 20, height: 20, borderRadius: '50%', background: u.accentColor, border: '1px solid #ffffff22', display: 'inline-block' }} />
                  <span style={{ fontFamily: 'var(--mono)', fontSize: 13, color: '#58c8ff' }}>{u.accentColor}</span>
                </span>
              </div>
            )}
            <div style={{ marginTop: 10, display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {u.verified && <span style={{ padding: '3px 10px', borderRadius: 999, background: '#3fb95022', color: '#3fb950', border: '1px solid #3fb95044', fontFamily: 'var(--mono)', fontSize: 11 }}>✅ Vérifié</span>}
              {u.bot && <span style={{ padding: '3px 10px', borderRadius: 999, background: '#5865f222', color: '#5865f2', border: '1px solid #5865f244', fontFamily: 'var(--mono)', fontSize: 11 }}>🤖 Bot</span>}
              {u.premium && <span style={{ padding: '3px 10px', borderRadius: 999, background: '#ff73fa22', color: '#ff73fa', border: '1px solid #ff73fa44', fontFamily: 'var(--mono)', fontSize: 11 }}>✨ Nitro</span>}
            </div>
          </div>

          {/* Liens */}
          <div style={{ padding: '12px 24px', borderTop: '1px solid #30363d', display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            <a href={`https://discord.com/users/${d.discordID}`} target="_blank" rel="noopener noreferrer"
              style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '6px 14px', borderRadius: 6, background: '#5865f222', border: '1px solid #5865f244', color: '#5865f2', fontFamily: 'var(--mono)', fontSize: 11, textDecoration: 'none' }}>
              💬 Profil Discord ↗
            </a>
            <a href={`https://discord.id/?id=${d.discordID}`} target="_blank" rel="noopener noreferrer"
              style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '6px 14px', borderRadius: 6, background: '#58a6ff22', border: '1px solid #58a6ff44', color: '#58c8ff', fontFamily: 'var(--mono)', fontSize: 11, textDecoration: 'none' }}>
              🔍 Discord.id ↗
            </a>
            <a href={`https://discorder.tools/user/${d.discordID}`} target="_blank" rel="noopener noreferrer"
              style={{ display: 'inline-flex', alignItems: 'center', gap: 6, padding: '6px 14px', borderRadius: 6, background: '#ffffff0a', border: '1px solid #ffffff15', color: 'var(--text2)', fontFamily: 'var(--mono)', fontSize: 11, textDecoration: 'none' }}>
              🛠️ Discorder.tools ↗
            </a>
          </div>
          <div style={{ padding: '8px 24px', borderTop: '1px solid #30363d', textAlign: 'center' }}>
            <span style={{ fontFamily: 'var(--mono)', fontSize: 10, color: 'var(--text3)' }}>Données extraites via APIs publiques · Discord CDN</span>
          </div>
        </div>
      </div>
    </>
  );
}