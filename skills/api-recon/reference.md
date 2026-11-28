# api-recon -- \u53c2\u8003\u624b\u518c

Grep \u914d\u65b9,`config.json` \u6a21\u677f\u4e0e\u6392\u969c.\u6240\u6709 grep \u9488\u5bf9 `js/` \u76ee\u5f55\u6267\u884c.bundle \u5355\u884c\u65f6\u53ef\u5148 `js-beautify` \u6216 `sed 's/}/}\n/g'`,\u901a\u5e38\u5e26\u4e0a\u4e0b\u6587\u7a97\u53e3\u7684 raw grep \u5373\u53ef.

## \u811a\u672c\u8bf4\u660e

`scripts/` \u5185\u6240\u6709\u6587\u4ef6\u5747\u4e3a**\u53c2\u8003\u6a21\u677f**,\u6267\u884c\u524d\u5fc5\u987b\u6309\u76ee\u6807\u7ad9\u70b9\u8c03\u6574.\u5178\u578b\u6539\u52a8\u70b9:

| \u811a\u672c | \u5e38\u89c1\u9700\u8c03\u6574\u9879 |
|---|---|
| `harvest_static.py` | endpoint \u6b63\u5219,webpack/Vite manifest \u89e3\u6790,\u5fae\u524d\u7aef publicPath,\u91cd\u8bd5/\u5e76\u53d1 |
| `runtime_harvest.js` | neutralize \u5b57\u6bb5\u540d\u4e0e\u6210\u529f\u503c,stub \u5339\u914d\u89c4\u5219\u4e0e body \u7ed3\u6784,routes \u6765\u6e90,WS \u5f55\u5236,`waitUntil`/`routeTimeout`/`proxy` |
| `preload.js` | `loginPathRe`,L1 stubs,`neutralize.fields`,`apiPattern`,\u662f\u5426\u542f\u7528 L3,`recordDetail`,`observe.*`,`neutralizeVueRouter` |
| `spider_mpa.py` | `--exclude` \u7834\u574f\u6027\u94fe\u63a5,cookie,depth/max,\u540c\u57df\u8fc7\u6ee4 |
| `extract_route_map.py` | `routeMap` / `routeLink` \u6b63\u5219,KEY \u547d\u540d\u6a21\u5f0f |
| `build_perm_tree.py` | `userRouteAuth` \u89e3\u6790,`ROOTS`/`PREFIX_PARENT` \u5c42\u7ea7\u542f\u53d1\u5f0f,stub \u5916\u5c42\u5b57\u6bb5\u540d |
| `config.json` | \u4ee5\u4e0a\u5168\u90e8\u7ad9\u70b9\u4e13\u5c5e\u53c2\u6570\u7684\u7edf\u4e00\u5165\u53e3 |

\u8c03\u6574\u540e\u7684\u6587\u4ef6\u5efa\u8bae\u653e\u5728\u4efb\u52a1\u5de5\u4f5c\u76ee\u5f55(\u5982 `recon/`),\u62a5\u544a\u4e2d\u6ce8\u660e\u76f8\u5bf9\u53c2\u8003\u811a\u672c\u7684\u5177\u4f53\u6539\u52a8.

---

## A. \u9006\u5411\u4e09\u9053\u95e8

### A1. \u6e32\u67d3\u95e8 -- \u300c\u5982\u4f55\u5224\u65ad\u5df2\u767b\u5f55?\u300d

```bash
grep -rhoaE '.{0,40}(isLogin|isAuthenticated|loggedIn|hasLogin|requireAuth)\b.{0,80}' js | head
grep -rhoaE 'function (getUser|getToken|getAuth)[0-9]?\([^)]*\)\{.{0,200}' js | head
grep -rhoaE '(localStorage|sessionStorage)\.getItem\("[^"]+"\)' js | sort -u
grep -rhoaE '(Cookies?|cookie)\.(get|load)\("[^"]+"\)' js | sort -u
grep -rhoaE '\batob\(|JSON\.parse\(|jwt|decode' js | head
```

\u627e\u94fe\u8def `isLogin = f(getUser())` -> `getUser = decode(storage.read(KEY))`,\u786e\u5b9a **\u5b58\u50a8\u952e**,**\u5bb9\u5668**(Cookie vs localStorage),**\u7f16\u7801**:

| \u7f16\u7801 | config \u4f2a\u9020\u65b9\u5f0f |
|---|---|
| \u660e\u6587\u5b57\u7b26\u4e32 / `"1"` / token | `"value": "anything-truthy"` |
| `JSON.parse(x)` | `"value": "json:{\"id\":1,\"username\":\"admin\"}"` |
| `JSON.parse(atob(x))` | `"value": "b64json:{\"id\":1,\"username\":\"admin\"}"` |
| JWT | \u65e0\u7b7e\u540d/`alg:none` JWT,\u6216 bundle \u5185\u5bc6\u94a5\u7b7e\u540d |
| \u52a0\u5bc6(SM2/AES/RSA) | \u627e\u786c\u7f16\u7801\u5bc6\u94a5;\u6e32\u67d3\u95e8\u4ec5\u9700\u53ef\u89e3\u7801 blob \u65f6\u53ef forge;\u5426\u5219\u9759\u6001\u515c\u5e95 |

-> \u5199\u5165 `cookies` / `localStorage`.

### A2. \u62e6\u622a\u5668\u95e8 -- \u300c\u4ec0\u4e48\u89e6\u53d1\u8df3 /login?\u300d

```bash
grep -rhoaE '.{0,60}(interceptors\.response|axios|request\.use).{0,120}' js | head
grep -rhoaE '.{0,40}(response_code|errcode|errno|\bcode\b|\bret\b|\bstatus\b)\s*[=!]==?\s*[\-0-9]{1,4}.{0,60}' js | head -20
grep -rhoaE '.{0,40}(\u672a\u767b\u5f55|\u8bf7\u91cd\u65b0\u767b\u5f55|\u767b\u5f55\u5df2\u8fc7\u671f|unauthorized|\u767b\u5f55\u5931\u6548|\u6388\u6743|token.{0,10}invalid).{0,40}' js | head
grep -rhoaE '.{0,30}(location\.href|router\.(push|replace)|navigate)\([^)]*login[^)]*\)' js | head
```

\u786e\u5b9a:**\u5b57\u6bb5\u540d**,**\u6210\u529f\u503c**(\u901a\u5e38 `0` \u6216 `200`),**\u89e6\u53d1\u8df3\u8f6c\u7684\u5931\u8d25\u503c**.\u7528 junk session \u9a8c\u8bc1:

```bash
curl -sk -X POST -H 'Cookie: <fakekey>=junk' https://target/api/<protected> -d '{}' -H 'Content-Type: application/json'
```

-> \u5199\u5165 `neutralize.fields` + `neutralize.success`.

### A3. \u5185\u5bb9\u95e8 -- \u300c\u83dc\u5355/\u6743\u9650\u4ece\u54ea\u6765?\u300d

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl|resource|nav)[^"]*"' js | sort -u
grep -rhoaE '.{0,30}(menus|permissions|menuList|routeList|authList|role_permissions)\b.{0,120}' js | head
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|hasPermission|checkAuth' js | head
grep -rhoaE '([A-Z_][A-Z0-9_]*):\{name:"[^"]*",link:"/[^"]+"\}' js | head
```

**\u4e24\u5c42\u6570\u636e**(\u5e38\u89c1\u4f01\u4e1a\u540e\u53f0):

| API | \u5178\u578b payload | \u6d88\u8d39\u65b9 |
|---|---|---|
| `.../role_permissions` | `{ permissions: string[], role_type }` | \u8def\u7531\u5b88\u536b,\u6309\u94ae\u7ea7 ACL |
| `.../permissions/all` | `tree[{ code, position, children }]` | \u4fa7\u680f\u83dc\u5355\u6e32\u67d3 |
| bundle \u5185 `userRouteAuth` | `{ CODE: { url, name? } }` | code -> \u524d\u7aef path |
| bundle \u5185 `routeMap` | `{ KEY: { name, link } }` | \u522b\u540d\u89e3\u6790(webpack `o.DASHBOARD`) |

\u8bfb\u6d88\u8d39\u65b9\u4ee3\u7801\u786e\u8ba4:`getResultTree(tree, permissions)` \u5982\u4f55\u8fc7\u6ee4,`v-if` / `hasAuth(code)` \u68c0\u67e5\u54ea\u4e2a\u5b57\u6bb5.

**\u624b\u5de5 forge**(\u5c0f\u7ad9\u70b9):\u6784\u5efa permissive payload -> `stubs`.

**\u5b8c\u6574\u6743\u9650\u6811\u8fd8\u539f**(\u5927\u7ad9\u70b9,\u4fa7\u680f/\u5b50\u6a21\u5757\u4ecd\u7a7a\u767d):\u89c1 **I \u8282**.

---

## B. config.json \u6a21\u677f

```json
{
  "baseUrl": "https://target/",
  "runtimeMode": "both",
  "chromium": "/usr/bin/chromium",

  "cookies": [
    { "name": "auth", "value": "b64json:{\"id\":1,\"username\":\"admin\",\"role\":\"admin\",\"func\":{},\"permissions\":[\"*\"]}" }
  ],
  "localStorage": { "token": "faketoken", "isLogin": "1" },

  "neutralize": {
    "fields": ["response_code", "code", "errno", "ret", "status"],
    "success": 0,
    "flags": { "success": true, "message": "ok" }
  },
  "forward": true,
  "loginUrlPattern": "/login",
  "apiPattern": "/api/|/rest/|/graphql",

  "mockTier": "L1+L2",
  "recordDetail": true,
  "observe": {
    "storageReads": false,
    "cookieReads": false,
    "xhrHeaders": true
  },
  "neutralizeVueRouter": true,
  "stubs": [
    {
      "match": "permissions/all|/menu|role_permissions",
      "body": {
        "response_code": 0, "code": 0,
        "data": {
          "permissions": ["*"],
          "menus": [
            { "name": "dashboard", "path": "/dashboard", "show": true, "children": [] },
            { "name": "alert", "path": "/alert", "show": true, "children": [] }
          ]
        }
      }
    }
  ],

  "explore": {
    "clickTabs": true,
    "clickTables": true,
    "pushStateFallback": true,
    "maxMenuItems": 50
  },

  "routes": ["/dashboard", "/alert", "/asset", "/device", "/report", "/config", "/system"],
  "waitMs": 1500, "perRouteMs": 900, "headless": true,
  "waitUntil": "domcontentloaded",
  "routeTimeout": 12000,
  "proxy": "",

  "captureResponses": true, "recordWs": true, "respMax": 600
}
```

\u5b57\u6bb5\u8bf4\u660e:
- `runtimeMode`:`depth`(Puppeteer),`coverage`(browser MCP),`both`
- `cookies[].value` \u524d\u7f00:`b64json:` -> base64(JSON);`json:` -> \u539f\u59cb JSON;\u65e0\u524d\u7f00 -> \u5b57\u9762\u91cf
- `forward: true` \u8f6c\u53d1\u771f\u5b9e\u8bf7\u6c42\u5e76\u6539\u5199\u7801\u5b57\u6bb5;`false` \u5b8c\u5168\u79bb\u7ebf stub
- `mockTier`:coverage \u6a21\u5f0f preload \u542f\u7528\u5c42\u7ea7,\u5982 `L1+L2`,`L1+L2+L3`
- `routes` \u6765\u81ea `routes.txt`;forge \u83dc\u5355\u540e harness \u81ea\u52a8\u8ffd\u52a0 `<a href>`
- `captureResponses` / `recordWs` \u4ec5 depth \u6a21\u5f0f\u6709\u6548
- `waitUntil`:\u5927\u578b SPA \u7528 `domcontentloaded`,\u907f\u514d `networkidle2` \u6302\u8d77
- `routeTimeout`:\u5355\u8def\u7531 `page.goto` \u8d85\u65f6(\u6beb\u79d2)
- `proxy`:Puppeteer `--proxy-server`;\u4e5f\u53ef\u8bbe `HTTP_PROXY` / `HTTPS_PROXY`

### B1. \u53cc stub \u6a21\u677f(role_permissions + permissions/all)

```json
"stubs": [
  {
    "match": "role_permissions",
    "body": {
      "response_code": 0,
      "data": {
        "permissions": ["MONITOR", "MONITOR_ALERT", "THREAT", "ASSETS_RISK"],
        "role_type": "SUPER_ADMIN"
      }
    }
  },
  {
    "match": "permissions/all",
    "body": {
      "response_code": 0,
      "data": [
        {
          "code": "MONITOR",
          "position": 1,
          "children": [
            { "code": "MONITOR_ALERT", "position": 1, "children": [] }
          ]
        }
      ]
    }
  }
]
```

\u5916\u5c42\u5b57\u6bb5\u540d(`response_code` / `code` / `data`)\u987b\u4e0e A2 \u62e6\u622a\u5668\u95e8\u4e00\u81f4;`permissions` \u987b\u8986\u76d6 tree \u4e2d\u6240\u6709 leaf code.

---

## C. coverage \u6a21\u5f0f:preload \u914d\u7f6e

\u7f16\u8f91 `scripts/preload.js` \u9876\u90e8 `CONFIG` \u5bf9\u8c61,\u6216\u901a\u8fc7 CDP \u6ce8\u5165\u524d\u66ff\u6362:

```javascript
const CONFIG = {
  loginPathRe: /\/(login|signin)(\/|$|\?)/i,
  mockTier: 'L1+L2',
  forward: true,
  recordDetail: true,
  extractUrlsFromResponse: true,
  neutralizeVueRouter: true,
  observe: { storageReads: false, cookieReads: false, xhrHeaders: true },
  neutralize: { fields: ['response_code', 'code'], success: 0 },
  stubs: [ /* \u540c config.json stubs */ ],
  apiPattern: /\/(api|apis|v\d+|dev|internal|graphql)\//i,
};
```

\u9a8c\u8bc1:`window.__API_RECON_PRELOAD__ === true` \u4e14 pathname \u7a33\u5b9a.

\u5bfc\u51fa\u5f55\u5236\u7ed3\u679c:

```javascript
JSON.stringify({
  apis: [...window.__API_RECON_LOG__],
  detail: window.__API_RECON_DETAIL__,
  routes: [...(window.__API_RECON_ROUTES__ || [])],
  observe: window.__API_RECON_OBSERVE__,
}, null, 2)
```

---

## D. preload / runtime Hook \u80fd\u529b

preload(coverage)\u4e0e runtime_harvest(depth)\u5185\u7f6e\u7684\u6d4f\u89c8\u5668 Hook \u80fd\u529b\u53ca\u8986\u76d6\u8303\u56f4:

| Hook \u80fd\u529b | \u5bf9 API \u53d1\u73b0\u7684\u4ef7\u503c | \u8986\u76d6 |
|---|---|---|
| Hook fetch / XHR.open | \u5f55\u8bf7\u6c42 URL/\u65b9\u6cd5 | [ok] `recordDetail` + `__API_RECON_LOG__` |
| Hook XHR.setRequestHeader | \u53d1\u73b0 Authorization \u7b49\u5934 | [ok] `observe.xhrHeaders` |
| Hook localStorage/cookie \u8bfb | \u786e\u8ba4\u4f1a\u8bdd\u952e\u540d | warning\ufe0f \u53ef\u9009 `observe.storageReads/cookieReads` |
| Vue \u83b7\u53d6\u8def\u7531 | \u8865\u5168 frontendRoutes | [ok] `__API_RECON_ROUTES__`(\u5df2\u52a0\u8f7d\u8def\u7531) |
| Vue \u8def\u7531\u5b88\u536b\u4e2d\u548c / \u767b\u5f55\u8df3\u8f6c\u963b\u65ad | \u6491\u5f00\u6a21\u5757\u89e6\u53d1 API | [ok] `neutralizeVueRouter` + \u539f\u751f\u8df3\u8f6c\u4e2d\u548c |
| React \u83b7\u53d6\u8def\u7531 | \u8865\u8def\u7531 | warning\ufe0f \u9759\u6001 + \u70b9\u51fb;\u65e0\u4e13\u7528 Hook |
| \u9875\u9762\u8df3\u8f6c\u963b\u65ad(\u767b\u5f55 path) | \u7559\u9875\u5206\u6790 | warning\ufe0f \u4ec5\u963b\u65ad\u767b\u5f55 path,\u907f\u514d\u6321\u4e1a\u52a1\u5bfc\u822a |
| Hook \u52a0\u5bc6\u5e93(CryptoJS/SM \u7b49) | \u52a0\u5bc6\u53c2\u6570 -> \u660e\u6587 API body | [x] \u987b\u624b\u5de5 Hook \u52a0\u5bc6\u51fd\u6570\u5165\u53c2;\u7ed3\u8bba\u5199 config |
| \u53cd\u8c03\u8bd5 bypass | \u5426\u5219 runtime \u5f55\u4e0d\u5230 API | [x] \u987b\u624b\u5de5\u5904\u7406;\u9759\u6001\u4ecd\u53ef\u7528 |

---

## E. Endpoint \u63d0\u53d6\u6b63\u5219(\u9759\u6001\u8fc7\u5c11\u65f6)

\u5728 `harvest_static.py` \u7684 `extract_endpoints` \u653e\u5bbd,\u6216\u624b\u52a8:

```bash
grep -rhoaE '"/[a-z][A-Za-z0-9_/\-]{3,}"' js | sort -u
grep -rhoaE '/api/[a-zA-Z0-9_./-]+' js | sort -u
```

---

## F. \u6392\u969c

| \u73b0\u8c61 | \u539f\u56e0 -> \u5904\u7406 |
|---|---|
| \u9759\u6001 API \u5f88\u5c11 | endpoint \u65b9\u8a00\u4e0d\u5339\u914d -> \u653e\u5bbd\u6b63\u5219(D \u8282) |
| chunk \u6570 << manifest | CSS-only \u6216\u672a\u90e8\u7f72 chunk;404 \u5df2\u91cd\u8bd5 |
| runtime \u4ecd\u663e\u793a\u767b\u5f55\u9875 | \u6e32\u67d3\u95e8\u9519\u8bef -> \u590d\u67e5 A1:\u952e\u540d,\u5bb9\u5668,\u7f16\u7801,domain |
| \u8fdb\u58f3\u4f46\u6a21\u5757\u7a7a\u767d | \u5185\u5bb9\u95e8 -> forge \u83dc\u5355(A3);`routes` path \u53ef\u80fd\u4e0d\u5bf9 |
| \u6bcf\u8def\u7531\u53ea\u6709 bootstrap/locale | \u6743\u9650\u7801\u4e0d\u5168 -> I \u8282\u6743\u9650\u6811\u8fd8\u539f;\u68c0\u67e5 `role_permissions` + `permissions/all` \u53cc stub |
| \u4fa7\u680f\u6709\u9879\u4f46\u5b50\u9875\u7a7a\u767d | tree \u7f3a intermediate \u8282\u70b9\u6216 code \u4e0e `userRouteAuth` \u4e0d\u4e00\u81f4 |
| \u6bcf\u4e2a API \u90fd\u8df3\u767b\u5f55 | \u62e6\u622a\u5668\u95e8 -> \u786e\u8ba4 `neutralize`;\u5d4c\u5957\u5b57\u6bb5\u9700\u6269\u5c55 walk \u903b\u8f91 |
| WS \u5e27\u4e3a 0 | \u9700\u7528\u6237\u4ea4\u4e92\u540e\u624d subscribe;\u52a0\u957f `perRouteMs` |
| \u54cd\u5e94\u4f53\u7a7a | \u4ec5 `forward: true` \u65f6\u6709\u771f\u5b9e\u54cd\u5e94 |
| Chromium \u7f3a\u5931 | \u5b89\u88c5 chromium \u6216\u8bbe\u7f6e `config.chromium` / `CHROMIUM` |
| Mock \u5f88\u591a\u4ecd\u56de\u767b\u5f55 | Hook \u592a\u665a\u6216\u7f3a `location.href` setter -> document-start + preload |
| \u5217\u8868\u5168\u7a7a | L3 \u7a7a\u6570\u7ec4\u6b63\u5e38;\u7ee7\u7eed\u70b9 Tab/\u8bbe\u7f6e/\u8be6\u60c5 |
| \u8bef\u628a Redux action \u5f53\u8def\u7531 | \u8fc7\u6ee4\u542b get/set/change/clear/toggle/upload \u7684\u5185\u90e8 path |
| Vue \u4ecd\u8df3\u767b\u5f55 | preload \u975e document-start -> \u6539\u6ce8\u5165\u65f6\u673a;\u6216 `neutralizeVueRouter: false` \u65f6\u624b\u52a8\u6e05\u5b88\u536b |
| \u54cd\u5e94\u91cc\u6709 URL \u4f46\u672a\u8fdb log | \u5f00 `extractUrlsFromResponse`;\u6216\u4ece `__API_RECON_DETAIL__` \u4eba\u5de5\u63d0\u53d6 |
| \u4e0d\u77e5 Authorization \u5934\u540d | \u5f00 `observe.xhrHeaders` \u6216 DevTools \u67e5\u770b\u8bf7\u6c42\u5934 |
| runtime \u6781\u6162 / \u8d85\u65f6 | \u6539 `waitUntil: domcontentloaded`;\u964d `routeTimeout`;\u52ff\u7528 `networkidle2` |
| \u4ee3\u7406\u8fde\u63a5\u5931\u8d25 | \u68c0\u67e5 `proxy` / \u73af\u5883\u53d8\u91cf;Puppeteer \u4e0e curl \u4ee3\u7406\u7aef\u53e3\u4e00\u81f4 |

---

## G. hardened \u76ee\u6807

\u670d\u52a1\u7aef\u9010\u6b65\u6821\u9a8c\u4f1a\u8bdd(\u4e0d\u53ef forge \u7684\u7b7e\u540d cookie,\u670d\u52a1\u7aef\u6e32\u67d3\u4e14\u4e0d\u53ef stub \u7684\u83dc\u5355)\u65f6,runtime \u4f1a\u5728 shell \u5904\u5361\u4f4f.\u9884\u671f\u884c\u4e3a:

- **\u9759\u6001\u8db3\u591f\u505a endpoint \u679a\u4e3e** -- \u6a21\u5757 path \u5728\u4ee3\u7801\u91cc
- \u82e5\u6388\u6743\u5141\u8bb8,\u7528**\u771f\u5b9e\u4f1a\u8bdd**\u8dd1\u540c\u4e00 harness:`forward: true`,\u65e0\u9700 neutralize,\u6355\u83b7\u771f\u5b9e methods/params/responses

---

## H. \u5355\u6b21\u4efb\u52a1\u6e05\u5355

1. \u786e\u8ba4\u6388\u6743\u8303\u56f4
2. **\u9605\u8bfb** `scripts/harvest_static.py` -> \u6309\u76ee\u6807\u8c03\u6574 -> \u8fd0\u884c -> \u5ba1 `api_static.txt`,`routes.txt`
3. **Phase 1b**:path \u951a\u70b9\u6269\u7a97 + \u7ed1\u5b9a\u5c42 -> `param_candidates.json`(J \u8282)
4. \u9006\u5411 A1/A2/A3 -> \u5199\u7ad9\u70b9\u4e13\u5c5e `config.json`
5. **\u9605\u8bfb\u5e76\u8c03\u6574** `runtime_harvest.js` / `preload.js` \u540e\u518d\u6267\u884c
6. `runtimeMode=depth`:`npm install` -> \u8fd0\u884c\u8c03\u6574\u540e\u7684 harvest \u811a\u672c
7. `runtimeMode=coverage/both`:document-start \u6ce8\u5165\u8c03\u6574\u540e\u7684 preload -> browser MCP \u52a8\u6001\u679a\u4e3e + **\u53c2\u6570\u89e6\u53d1\u77e9\u9635**
8. \u6a21\u5757\u4e0d\u6e32\u67d3 -> **I \u8282\u6743\u9650\u6811\u8fd8\u539f** -> patch stubs -> \u91cd\u8dd1
9. \u53c2\u6570\u591a\u6837\u672c diff + \u9519\u8bef\u53cd\u63a8 -> `params_merged.json`
10. \u5408\u5e76 -> `site_map.json` + `api_merged.txt`,\u8bda\u5b9e\u6807\u6ce8\u8986\u76d6,\u7f3a\u53e3\u53ca\u811a\u672c\u6539\u52a8\u70b9

---

## I. \u6743\u9650\u6811\u8fd8\u539f(Phase 4 \u6df1\u5316)

\u5f53 forge \u7b80\u5355 `menus: [{ path, show: true }]` \u65e0\u6548,\u5b50\u6a21\u5757\u4ecd\u4e0d mount \u65f6\u4f7f\u7528.

### I1. \u5b9a\u4f4d auth \u6a21\u5757

```bash
grep -l 'userRouteAuth' js/*.js
grep -l 'routeMap\|routeLink' js/*.js
grep -rhoaE 'getResultTree|role_permissions|permissions/all' js | head
```

\u8bb0\u5f55:**\u6743\u9650 API path**,**\u54cd\u5e94\u5b57\u6bb5\u540d**,**\u6d88\u8d39 chunk \u6587\u4ef6\u540d**.

### I2. \u63d0\u53d6 routeMap

```bash
python3 scripts/extract_route_map.py recon/js recon/
# \u4ea7\u51fa recon/route_map.json
```

\u82e5 `[!] no routeMap pattern found`:\u653e\u5bbd `extract_route_map.py` \u4e2d\u6b63\u5219,\u6216\u624b\u5de5 grep:

```bash
grep -rhoaE '([A-Z_][A-Z0-9_]*):\{name:"[^"]*",link:"/[^"]+"\}' js | head -20
```

### I3. \u6784\u5efa\u6743\u9650\u6811 + stub

```bash
python3 scripts/build_perm_tree.py recon/js recon/ --config recon/config.json
```

\u811a\u672c\u903b\u8f91:
1. \u89e3\u6790 `userRouteAuth={MONITOR:{url:...},...}`(\u542b webpack \u522b\u540d `He=o.DASHBOARD`)
2. \u7528 `route_map.json` \u89e3\u6790 alias -> \u771f\u5b9e path
3. \u6309 code \u524d\u7f00\u63a8\u65ad parent(`MONITOR_ALERT` -> `MONITOR`)
4. \u8f93\u51fa `permissions_tree.json`,`permissions_all_stub.json`,`role_permissions_stub.json`
5. `--config` \u65f6\u81ea\u52a8\u5199\u5165 `config.json` \u7684 `stubs` \u4e0e\u6269\u5c55 `routes`

**\u6309\u76ee\u6807\u8c03\u6574**(\u5728\u811a\u672c\u9876\u90e8):
- `DEFAULT_ROOTS`:\u9876\u7ea7\u6a21\u5757 code \u5217\u8868
- `DEFAULT_PREFIX_PARENT`:`PREFIX_` -> parent \u6620\u5c04
- `DEFAULT_EXTRA_PARENT`:\u975e\u524d\u7f00\u5173\u7cfb\u7684 orphan \u8282\u70b9

### I4. \u6821\u9a8c stub \u4e00\u81f4\u6027

```bash
# permissions \u6570\u91cf\u5e94 ~= userRouteAuth \u6761\u76ee\u6570
wc -l recon/perm_codes_all.txt
# routes \u5e94\u8986\u76d6 route_map \u5168\u90e8 link
python3 -c "import json; m=json.load(open('recon/route_map.json')); r=set(json.load(open('recon/config.json'))['routes']); print('missing', [v['link'] for v in m.values() if v['link'] not in r])"
```

### I5. \u91cd\u8dd1 runtime \u5e76\u5bf9\u6bd4

```bash
node recon/runtime_harvest.js recon/config.json
# \u5bf9\u6bd4 forge \u524d\u540e runtime_api.json \u6761\u6570;\u68c0\u67e5 /attack,/asset \u7b49\u662f\u5426\u51fa\u73b0\u6a21\u5757 API
```

| forge \u524d | forge \u540e(\u6210\u529f) |
|---|---|
| \u6bcf\u8def\u7531\u76f8\u540c 3-5 \u6761 bootstrap | \u4e0d\u540c\u8def\u7531\u89e6\u53d1\u4e0d\u540c module API |
| \u4ec5 `/api/locale/language` | \u51fa\u73b0 `/api/web/...` \u6a21\u5757 endpoint |
| `routes.txt` \u4e2a\u4f4d\u8def\u7531 | `routes` 80-110+ \u6765\u81ea route_map |

### I6. \u4ecd\u5931\u8d25\u65f6

- **coverage \u6a21\u5f0f**:\u70b9\u51fb\u4fa7\u680f + Tab,\u6743\u9650 gating \u53ef\u80fd\u5728\u4ea4\u4e92\u540e\u624d\u8bf7\u6c42
- **stub \u5b57\u6bb5**:\u5bf9\u6bd4\u771f\u5b9e API(curl + \u771f\u5b9e session)\u4e0e stub \u7684 nesting
- **\u989d\u5916\u5b88\u536b**:grep `hasPermission|checkRole|func.` \u7b49\u6309\u94ae\u7ea7\u68c0\u67e5,\u6269\u5c55 `role_permissions.permissions`
- **\u9759\u6001\u515c\u5e95**:\u6a21\u5757 API path \u4ecd\u5728 `api_static.txt`,runtime \u4ec5\u8865 METHOD/body;\u53c2\u6570\u4fdd\u7559 `param_candidates.json` + \u5df2\u5f55\u6837\u672c

---

## J. \u53c2\u6570\u9006\u5411(Phase 1b / 5b / 5c)

**\u65b9\u6cd5\u8bba,\u975e\u901a\u7528\u811a\u672c.** \u627e path \u7528\u6b63\u5219;\u627e\u53c2\u6570\u7528\u951a\u70b9\u6269\u7a97 + UI \u7ed1\u5b9a\u94fe + \u591a\u6837\u672c diff + \u9519\u8bef\u53cd\u63a8.

### J1. \u951a\u70b9\u6269\u7a97 -- \u4ece path \u627e\u7ec4\u5305\u5bf9\u8c61

```bash
# \u4ee5 Phase 1 \u5df2\u77e5 path \u4e3a\u951a
grep -n '"/api/user/list"' js/*.js
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' js | head
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' js | head
grep -rhoaE '(get|post|put|delete|patch)\([^,]+,\s*\{' js | head
```

### J2. \u5305\u88c5\u5c42\u4e0e\u4f20\u8f93\u5f62\u6001

```bash
# axios / \u7edf\u4e00 request
grep -rhoaE '(axios|request)\.(get|post|put|delete|patch)\(' js | head
grep -rhoaE 'interceptors\.(request|response)' js | head

# GraphQL
grep -rhoaE '(query|mutation)\s+\w+|gql`|graphql\(' js | head
grep -rhoaE '\$[a-zA-Z_]+\s*:\s*(Int|String|Boolean|\[)' js | head

# FormData / multipart
grep -rhoaE 'FormData|\.append\(' js | head

# \u8def\u5f84\u53c2\u6570
grep -rhoaE 'path:\s*"/[^"]*:[^"]+"' js | head
grep -rhoaE 'useParams|route\.params|\$route\.params' js | head
```

### J3. \u6821\u9a8c\u95e8 -- \u5fc5\u586b / \u683c\u5f0f / \u679a\u4e3e

```bash
grep -rhoaE '(required|message|pattern|enum|validator)\s*:' js | head
grep -rhoaE 'yup\.|zod\.|async-validator|Form\.Item|a-form-item|el-form-item' js | head
grep -rhoaE 'rules\s*:\s*\[|name:\s*["\'][a-zA-Z_]+["\']' js | head
grep -rhoaE 'label.*value|options\s*:\s*\[' js | head
```

### J4. \u7ed1\u5b9a\u5c42 -- \u8868\u5355 -> API

```bash
grep -rhoaE 'onFinish|handleSubmit|getFieldsValue|validateFields' js | head
grep -rhoaE '(pick|omit|transform|dayjs|moment)\(' js | head
```

runtime \u8865\u4f4d:DevTools -> Network -> \u8bf7\u6c42 -> **\u53d1\u8d77\u7a0b\u5e8f**(call stack)\u4ece `fetch`/`send` \u5f80\u4e0a\u8ffd\u7ec4\u5305\u51fd\u6570.

### J5. \u52a0\u5bc6\u53c2\u6570

```bash
grep -rhoaE 'encrypt|decrypt|sign|CryptoJS|sm2|sm3|sm4|RSA|AES' js | head
```

**\u52ff\u5728\u5bc6\u6587\u4e0a\u731c\u5b57\u6bb5** -- Hook \u52a0\u5bc6\u51fd\u6570**\u5165\u53c2**,\u5728\u52a0\u5bc6\u524d\u5f55 plaintext payload;\u7ed3\u8bba\u5199 `config.json` / `param_candidates.json`.

### J6. \u53c2\u6570\u89e6\u53d1\u77e9\u9635(Phase 3 \u5fc5\u505a)

\u5bf9\u6bcf\u6a21\u5757\u6309\u64cd\u4f5c\u5404\u5f55\u4e00\u6b21,diff \u8bf7\u6c42 body/query:

| \u64cd\u4f5c | \u5173\u6ce8 |
|---|---|
| \u5217\u8868\u9996\u5c4f | \u5206\u9875\u9ed8\u8ba4\u503c |
| \u641c\u7d22 | keyword,filters |
| \u9ad8\u7ea7\u7b5b\u9009 | optional \u5b57\u6bb5 |
| \u65b0\u5efa/\u7f16\u8f91 | \u5b8c\u6574 entity |
| \u6279\u91cf/\u5bfc\u51fa | `ids[]`,`exportType` |
| \u6392\u5e8f/\u7ffb\u9875 | `sortField`,`order` |

\u4ea7\u51fa `param_samples.json`:`[{ "path", "method", "action": "search", "body", "query", "headers" }]`

### J7. \u7f6e\u4fe1\u5ea6\u89c4\u5219

| \u7f6e\u4fe1\u5ea6 | \u6761\u4ef6 |
|---|---|
| **\u9ad8** | \u9759\u6001 callsite + runtime >=2 \u6837\u672c\u4e00\u81f4 |
| **\u4e2d** | \u4ec5\u9759\u6001,\u6216\u4ec5 1 \u6b21 runtime |
| **\u4f4e** | \u54cd\u5e94/\u9519\u8bef\u53cd\u63a8,\u672a\u4e8c\u6b21\u9a8c\u8bc1 |
| **\u5f85\u89e6\u53d1** | \u9759\u6001\u5df2\u77e5\u5b57\u6bb5,UI/\u6743\u9650\u672a\u8dd1\u5230 |

### J8. \u573a\u666f\u5feb\u914d

| \u573a\u666f | \u987a\u5e8f |
|---|---|
| REST \u5217\u8868\u9875 | J1 \u7ec4\u5305\u5bf9\u8c61 -> J6 \u56db\u6b21 diff -> J3 rules |
| \u65b0\u5efa/\u7f16\u8f91\u8868\u5355 | J3 Form name -> J4 submit \u94fe -> runtime \u63d0\u4ea4 + \u6545\u610f\u7559\u7a7a\u770b 400 |
| GraphQL | J2 variables \u58f0\u660e -> runtime \u5404 operation \u5f55 variables |
| \u52a0\u5bc6 body | J5 Hook \u5165\u53c2 -> \u52a0\u5bc6\u524d\u5b57\u6bb5\u5373\u771f\u5b9e params |

### J9. \u4e0e api-recon \u9636\u6bb5\u6620\u5c04

| api-recon | \u53c2\u6570 recon |
|---|---|
| Phase 1 \u9759\u6001 | J1 \u951a\u70b9\u6269\u7a97 |
| Phase 2 A2 \u62e6\u622a\u5668 | \u5168\u5c40\u6ce8\u5165\u5b57\u6bb5(tenantId,sign) |
| Phase 3 runtime | J6 \u89e6\u53d1\u77e9\u9635 + `param_samples.json` |
| Phase 4 \u6743\u9650\u6811 | \u4e0d\u540c\u6a21\u5757\u8868\u5355\u4e0d\u540c -> \u6743\u9650\u591f\u624d\u89e6\u53d1\u5168\u5b57\u6bb5 |
| Phase 5 \u5408\u5e76 | `params_merged.json` + \u7f6e\u4fe1\u5ea6;\u52ff\u5355\u6837\u672c\u5b9a\u5fc5\u586b |

### J10. \u6392\u969c

| \u73b0\u8c61 | \u5904\u7406 |
|---|---|
| \u9759\u6001\u6709\u5b57\u6bb5\u540d runtime \u4ece\u672a\u51fa\u73b0 | \u6807\u6ce8\u300c\u5f85\u89e6\u53d1\u300d;\u8865\u6743\u9650\u6811 / \u70b9\u9ad8\u7ea7\u7b5b\u9009 / \u8054\u52a8 select \u5404 option |
| \u540c path \u4e0d\u540c body \u5f62\u72b6 | \u6b63\u5e38 -- \u6309 `action` \u5206\u6761\u8bb0\u5f55,\u52ff\u5f3a\u884c\u5408\u5e76 schema |
| stub \u54cd\u5e94\u5047\u4f46\u60f3\u770b params | **\u770b outbound \u8bf7\u6c42** body/headers,\u52ff\u4ece stub \u54cd\u5e94\u53cd\u63a8 |
| 400 \u62a5 nested field | \u6ce8\u610f\u5916\u5c42\u5305\u88c5 `data`/`bizData`/`variables` |
| GraphQL \u53ea\u89c1 operation \u540d | \u5c55\u5f00 `variables` JSON;\u9759\u6001\u627e `$var: Type` |

---
