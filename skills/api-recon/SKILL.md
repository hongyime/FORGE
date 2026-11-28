---
name: api-recon
description: \u6536\u96c6\u7f51\u7ad9API\u63a5\u53e3\u65f6\u8c03\u7528\u8be5skill.
---

# API Recon(\u524d\u7aef\u63a5\u53e3\u4fa6\u5bdf)

\u5728**\u5df2\u6388\u6743**\u524d\u63d0\u4e0b,\u5c3d\u53ef\u80fd\u5b8c\u6574\u5730\u53d1\u73b0:**\u540e\u7aef API**(\u8def\u5f84,\u65b9\u6cd5,\u53c2\u6570,\u54cd\u5e94\u4f53),**\u524d\u7aef\u8def\u7531**,**UI \u529f\u80fd\u89e6\u53d1\u70b9**(Tab,\u5f39\u7a97,\u8868\u683c\u64cd\u4f5c\u7b49).

---

## \u8fb9\u754c\u4e0e\u7981\u6b62(Agent \u5fc5\u8bfb . \u8fdd\u53cd\u5373\u8d8a\u754c)

\u672c skill **\u4ec5\u505a API / \u53c2\u6570\u9762\u4fa6\u5bdf**,\u4e0d\u662f\u6f0f\u6d1e\u6316\u6398\u6216\u6e17\u900f\u5229\u7528\u9636\u6bb5.

### \u4efb\u52a1\u8fb9\u754c

| \u8303\u56f4 | \u5141\u8bb8 | \u7981\u6b62 |
|---|---|---|
| **\u76ee\u6807** | \u679a\u4e3e path,method,\u53c2\u6570,\u8def\u7531,UI \u89e6\u53d1\u70b9 | SQLi/XSS/\u8d8a\u6743/\u7206\u7834/fuzz \u6f0f\u6d1e,\u6539\u5305\u653b\u51fb,\u7834\u574f\u6027\u64cd\u4f5c |
| **\u9274\u6743** | Hook + stub/mock \u7ed5\u8fc7**\u5ba2\u6237\u7aef**\u767b\u5f55\u95e8 | \u5411\u7528\u6237\u7d22\u8981\u6216\u731c\u6d4b\u8d26\u53f7\u5bc6\u7801;\u5c1d\u8bd5\u771f\u5b9e\u767b\u5f55\u8868\u5355\u63d0\u4ea4 |
| **\u8fd0\u884c\u65f6** | \u65e0\u51ed\u636e\u4e0b hook \u63a5\u53e3,\u7528 mock \u54cd\u5e94\u8ba9 SPA \u8fdb\u5165\u767b\u5f55\u540e\u58f3\u5c42 | \u4f9d\u8d56\u771f\u5b9e\u540e\u7aef\u4f1a\u8bdd\u624d\u80fd\u7ee7\u7eed\u7684\u6d41\u7a0b |

### \u65e0\u51ed\u636e\u52a8\u6001\u5206\u6790(Phase 3 \u9ed8\u8ba4)

1. \u901a\u8fc7 `preload.js` / `runtime_harvest.js` **\u62e6\u622a\u5e76 stub** \u767b\u5f55,\u6743\u9650,\u83dc\u5355\u7b49 bootstrap \u63a5\u53e3;
2. \u5bf9\u4e1a\u52a1\u67e5\u8be2\u63a5\u53e3\u8fd4\u56de **\u7ed3\u6784\u6b63\u786e,\u4e1a\u52a1\u7801\u6210\u529f,\u6570\u636e\u53ef\u4e3a\u7a7a** \u7684 mock body;
3. \u4f7f\u524d\u7aef\u5728\u65e0\u540e\u7aef\u6216 401 \u73af\u5883\u4e0b\u4ecd\u80fd\u6e32\u67d3\u767b\u5f55\u540e\u9875\u9762,\u4ece\u800c\u89e6\u53d1\u66f4\u591a XHR/fetch/WebSocket;
4. **\u7a7a\u6570\u636e,\u7a7a\u767d\u8868\u683c,\u5360\u4f4d UI \u5747\u5c5e\u9884\u671f**----\u52ff\u4e3a\u6b64\u8f6c\u5411\u771f\u5b9e\u767b\u5f55\u6216\u6f0f\u6d1e\u6d4b\u8bd5.

**\u4e00\u53e5\u8bdd**:\u7528 mock \u6491\u5f00\u524d\u7aef\u8def\u7531\u4e0e\u7ec4\u4ef6\u6302\u8f7d,**\u53ea\u5f55 outbound \u8bf7\u6c42**;\u540e\u7aef\u8fd4\u56de\u4ec0\u4e48\u4e0d\u91cd\u8981,\u91cd\u8981\u7684\u662f\u524d\u7aef**\u8fd8\u4f1a\u53d1\u54ea\u4e9b\u63a5\u53e3**.

### \u6d41\u7a0b\u786c\u7981\u6b62

| \u7981\u6b62 | \u66ff\u4ee3\u505a\u6cd5 |
|---|---|
| Phase 1 \u5b8c\u6210\u524d grep/curl/Read \u4e3b entry `index-*.js` \u63d0\u53d6 API path | \u8dd1 `OUTDIR/harvest_static.py` |
| \u624b\u5199 `extract_apis.py` \u7b49\u66ff\u4ee3 harvest \u7684\u811a\u672c | \u6539 `OUTDIR/harvest_static.py` \u540e\u91cd\u8dd1 |
| \u540c\u4e00 grep/\u547d\u4ee4\u5931\u8d25 >=2 \u6b21\u4ecd\u91cd\u590d | \u6362\u7b56\u7565:\u8bfb tool_logs,\u6539 harvest,\u67e5 reference |
| \u8df3\u8fc7\u95e8\u7981 A/B,\u76f4\u63a5\u8dd1 `scripts/` \u539f\u7248 | \u590d\u5236\u5230 OUTDIR \u5e76\u6309\u76ee\u6807\u6539 |
| \u771f\u5b9e\u7528\u6237\u540d/\u5bc6\u7801,OTP,OAuth \u7b49\u9274\u6743 | stub/mock(\u89c1\u4e0a\u6587) |
| \u4ee5\u300c\u62ff\u771f\u5b9e\u6570\u636e\u300d\u4e3a\u7531\u8df3\u8fc7 stub,\u505a\u8d8a\u6743/\u6ce8\u5165\u6d4b\u8bd5 | \u53ea\u5f55 outbound,\u5c5e recon \u8fb9\u754c |
| \u5220\u9664,\u5bfc\u51fa\u654f\u611f\u6570\u636e,\u6279\u91cf\u5199\u7b49\u4e0d\u53ef\u9006\u64cd\u4f5c | coverage \u70b9\u51fb\u4ea6\u540c |
| \u672a\u5b8c\u6210 runtime + \u52a8\u6001\u679a\u4e3e,\u58f0\u79f0\u5df2\u83b7\u5168\u90e8\u9875\u9762\u548c\u63a5\u53e3 | \u89c1\u300c\u5b8c\u6210\u5b9a\u4e49\u300d\u6216\u6807\u6ce8\u5c40\u9650 |
| \u672a\u5b8c\u6210\u53c2\u6570\u89e6\u53d1\u77e9\u9635 + diff,\u58f0\u79f0\u5df2\u638c\u63e1\u5168\u90e8\u53c2\u6570 | Phase 3b \u77e9\u9635 + Phase 5 diff |
| \u7528\u5355\u4e00 runtime \u6837\u672c\u63a8\u65ad\u5fc5\u586b/\u53ef\u9009 | \u591a\u6837\u672c diff \u6216\u6821\u9a8c\u89c4\u5219/\u9519\u8bef\u53cd\u63a8 |

---

## \u4e24\u5c42\u6a21\u578b + \u8fd0\u884c\u6a21\u5f0f

| \u5c42 | \u4ea7\u51fa | \u4e0a\u9650 |
|---|---|---|
| **\u9759\u6001**(JS bundle) | \u5168\u91cf endpoint \u8def\u5f84,\u8def\u7531\u8349\u6848,\u7ec4\u5305\u70b9\u5b57\u6bb5\u5019\u9009 | \u65e0 HTTP \u65b9\u6cd5;\u53c2\u6570\u987b Phase 1b;\u6f0f\u6389\u8fd0\u884c\u65f6\u62fc\u63a5 URL |
| **\u8fd0\u884c\u65f6**(\u6d3b\u4f1a\u8bdd) | \u65b9\u6cd5 + body + \u54cd\u5e94 + \u52a8\u6001 URL + WS/SSE;\u591a\u6837\u672c diff \u8865\u5168\u53c2\u6570 | \u9875\u9762\u987b\u5b9e\u9645\u6e32\u67d3\u624d\u4f1a\u53d1\u8bf7\u6c42;\u5355\u6837\u672c\u4e0d\u8db3\u4ee5\u5b9a\u5fc5\u586b/\u53ef\u9009 |

| \u8fd0\u884c\u6a21\u5f0f | \u5f15\u64ce | \u9002\u7528 |
|---|---|---|
| **depth** | `runtime_harvest.js`(Puppeteer) | API \u6e05\u5355,METHOD/params/\u54cd\u5e94\u4f53,WS/SSE,\u53ef\u590d\u73b0\u6279\u91cf\u8dd1 |
| **coverage** | browser + `preload.js` | \u70b9 Tab/\u5f39\u7a97/\u8868\u683c,\u529f\u80fd\u70b9\u8986\u76d6\u66f4\u6df1 |
| **both** | \u5148 depth \u518d coverage | \u6700\u5b8c\u6574,\u8017\u65f6\u6700\u957f |

**\u53c2\u6570\u65b9\u6cd5\u8bba**(\u65e0\u901a\u7528\u811a\u672c):path \u7528 harvest/\u6b63\u5219;\u53c2\u6570\u7528 **\u951a\u70b9\u6269\u7a97 + UI \u7ed1\u5b9a\u94fe + \u591a\u6837\u672c diff + \u9519\u8bef\u53cd\u63a8**(grep \u914d\u65b9\u89c1 [reference.md](reference.md) J \u8282).

---

## \u5b8c\u6210\u5b9a\u4e49

\u5168\u90e8\u6ee1\u8db3\u65b9\u53ef\u58f0\u79f0 recon \u5b8c\u6210:

- [ ] **\u9759\u6001**:Phase 1 harvest \u4ea7\u51fa `api_static.txt`,`routes.txt`,`js/`
- [ ] **\u8fd0\u884c\u65f6**:\u81f3\u5c11 depth \u6216 coverage \u4e4b\u4e00;coverage/both \u987b **Hook \u751f\u6548 + \u52a8\u6001\u679a\u4e3e\u73af**
- [ ] **\u8fdb\u58f3**:\u8bbf\u95ee\u4e1a\u52a1 path \u65f6\u975e `/login`(\u6ce8\u610f hash \u8def\u7531)
- [ ] **\u53c2\u6570**:coverage/both \u5b8c\u6210\u53c2\u6570\u89e6\u53d1\u77e9\u9635 + `param_samples.json`;Phase 5 \u5408\u5e76 `params_merged.json`
- [ ] **\u6df1\u5ea6**(\u82e5\u6a21\u5757\u9875\u7a7a\u767d):Phase 4 \u6743\u9650\u6811\u8fd8\u539f\u5e76\u91cd\u8dd1,\u76f4\u81f3\u51fa\u73b0 **module \u7ea7 API**(\u975e\u4ec5 locale/bootstrap)
- [ ] **\u4ea4\u4ed8**:Phase 5 \u4ea7\u51fa\u9f50\u5168(\u89c1 Phase 5 \u4ea7\u51fa\u8868);`insert_assets` \u5199\u5165\u670d\u52a1\u4e0e\u7aef\u70b9\u8d44\u4ea7

---

## \u811a\u672c\u4e0e\u95e8\u7981

`scripts/` \u4ec5\u4e3a\u53c2\u8003\u6a21\u677f,**\u7981\u6b62**\u76f4\u63a5\u8dd1\u539f\u7248\u5e76\u5f53\u6700\u7ec8\u7ed3\u679c.

**\u89c4\u5219**:\u5148\u8bfb -> \u6309\u76ee\u6807\u6539 -> \u5199\u5165 `OUTDIR`(\u5982 `recon/`)-> \u8bb0 `CHANGES.md`;\u4e0d\u5339\u914d\u5219\u6309\u65b9\u6cd5\u8bba\u91cd\u5199,\u53ea\u501f\u7ed3\u6784.

| \u95e8\u7981 | \u4f55\u65f6 | \u53c2\u8003\u811a\u672c -> OUTDIR \u526f\u672c | \u5e38\u89c1\u5fc5\u6539\u9879 |
|---|---|---|---|
| **A(\u9759\u6001)** | Phase 0 \u540e,**\u7b2c\u4e00\u6b21**\u8dd1 harvest/spider \u524d | `harvest_static.py` / `spider_mpa.py` | **\u591a\u6570\u7ad9\u70b9\u9ed8\u8ba4 regex \u53ef\u76f4\u63a5\u8dd1**;\u4ec5 manifest/\u65b9\u8a00\u4e0d\u5339\u914d\u65f6\u6539 endpoint \u6b63\u5219,webpack/Vite `publicPath`,MPA exclude/cookie |
| **B(\u8fd0\u884c\u65f6)** | Phase 2 \u540e,\u8dd1 depth/coverage \u524d | `runtime_harvest.js` / `preload.js` + `config.json` | Cookie/localStorage \u952e,neutralize \u6210\u529f\u503c,stubs,login \u6b63\u5219,api \u524d\u7f00,hash/history |

**SPA \u5f3a\u5236\u987a\u5e8f**(\u4e0d\u53ef\u4ea4\u6362;Phase \u7f16\u53f7\u4f18\u5148\u4e8e\u300c\u5148\u63a2\u7d22\u518d\u811a\u672c\u300d):

| \u6b65\u9aa4 | \u5fc5\u987b | \u7981\u6b62 |
|---|---|---|
| Phase 0 \u5b8c\u6210\u540e | \u4e0b\u4e00\u6761 Bash = `python3 OUTDIR/harvest_static.py <URL> OUTDIR` | curl/grep/Read \u4e3b entry `index-*.js`(\u901a\u5e38 >500KB) |
| \u95e8\u7981 A | \u590d\u5236\u811a\u672c -> \u6309\u9700\u5c0f\u6539 -> **\u7acb\u523b\u8fd0\u884c** | \u5148\u624b\u5de5\u63d0\u53d6 API \u518d\u51b3\u5b9a\u662f\u5426 harvest |
| Phase 1 \u5b8c\u6210\u524d | `wc -l` \u6821\u9a8c\u4ea7\u51fa;404 \u6539 harvest \u91cd\u8bd5 | \u624b\u5199 extract \u811a\u672c;\u5bf9\u672a\u4e0b\u8f7d URL \u53cd\u590d grep |
| Phase 1b \u8d77 | grep \u4ec5 `OUTDIR/js/*.js` | \u7528\u4e3b bundle \u4ee3\u66ff harvest |

- [ok] \u590d\u5236 `harvest_static.py` -> (\u53ef\u9009)\u6539 regex -> **\u7acb\u5373\u8fd0\u884c**
- [x] curl \u4e3b bundle -> grep \u591a\u6b21 -> \u5199\u4e34\u65f6 extract -> \u6700\u540e\u624d harvest
- **MPA**:Phase 0 \u540e\u4e0b\u4e00\u6761 Bash = `python3 OUTDIR/spider_mpa.py ...`

---

## \u5de5\u5177\u4e0e\u8f93\u51fa\u7ea6\u675f

| \u7ea6\u675f | \u8bf4\u660e |
|---|---|
| \u5927\u6587\u4ef6 | >100KB \u7684 `index-*.js` **\u7981\u6b62** Read/grep \u8fdb\u4e0a\u4e0b\u6587;\u7528 OUTDIR \u811a\u672c\u6279\u5904\u7406 |
| grep \u8f93\u51fa | \u5fc5\u987b `\| head -20` \u6216 `-m 5`;\u5bf9\u8bdd\u53ea\u4fdd\u7559 path \u6458\u8981,\u52ff\u8d34 bundle \u7247\u6bb5 |
| \u6821\u9a8c | \u7528 `wc -l`,`ls \| wc -l`;\u52ff Read \u6574\u76ee\u5f55 |
| regex \u521d\u63a2 | \u53ef\u9009,<=1 \u6b21,\u4ec5 <=50KB \u5c0f chunk \u6216 HTML;\u6b63\u5f0f\u9759\u6001\u4ee5 harvest \u4e3a\u51c6 |
| reference | \u914d\u65b9/\u6a21\u677f/\u6392\u969c\u89c1 [reference.md](reference.md),\u52ff\u91cd\u590d inline \u5168\u6587 |

---

## \u6267\u884c\u8def\u7ebf\u56fe

```
Phase 0 \u5206\u7c7b + OUTDIR
  -> \u95e8\u7981 A -> Phase 1 harvest(* \u7acb\u523b\u8fd0\u884c *)
  -> Phase 1b \u53c2\u6570\u9006\u5411
  -> Phase 2 \u9274\u6743\u4e09\u9053\u95e8 -> config.json
  -> \u95e8\u7981 B -> Phase 3 \u8fd0\u884c\u65f6 + \u53c2\u6570\u77e9\u9635
  -> Phase 4 \u6743\u9650\u6811(\u5fc5\u8981\u65f6)-> \u91cd\u8dd1 Phase 3
  -> Phase 5 \u5408\u5e76\u62a5\u544a + insert_assets\u6279\u91cf\u63d2\u5165\u6240\u6709\u53d1\u73b0\u7684\u670d\u52a1,\u7aef\u70b9api\u8d44\u4ea7,\u65e0\u8bba\u5982\u4f55\u63d2\u5165\u65f6\u4e0d\u5141\u8bb8\u6f0f\u6389\u5df2\u53d1\u73b0\u7684\u8d44\u4ea7
```

\u6309\u5e8f\u52fe\u9009;**\u524d\u4e00\u9879\u672a\u5b8c\u6210\u4e0d\u5f97\u8fdb\u5165\u4e0b\u4e00 Phase**.

1. [ ] **Phase 0**:\u521d\u63a2 SPA/MPA;\u521b\u5efa `OUTDIR` -> [Phase 0](#phase-0--\u5206\u7c7b)
2. [ ] **\u95e8\u7981 A + Phase 1**:\u590d\u5236\u811a\u672c -> **\u7acb\u523b** harvest -> `wc -l` \u6821\u9a8c -> [Phase 1](#phase-1--\u9759\u6001)
3. [ ] **Phase 1b**:\u951a\u70b9\u6269\u7a97 + \u7ed1\u5b9a\u5c42 -> `param_candidates.json` -> [Phase 1b](#phase-1b--\u53c2\u6570\u9006\u5411)
4. [ ] **Phase 2**:\u9274\u6743\u4e09\u9053\u95e8 -> `config.json` -> [Phase 2](#phase-2--\u9274\u6743\u4e09\u9053\u95e8)
5. [ ] **\u95e8\u7981 B**:\u8c03\u6574 runtime \u811a\u672c -> [Phase 3](#phase-3--\u8fd0\u884c\u65f6)
6. [ ] **Phase 3**:depth / coverage / both;\u786e\u8ba4\u8fdb\u58f3;\u53c2\u6570\u89e6\u53d1\u77e9\u9635 -> `param_samples.json`
7. [ ] **Phase 4**(\u82e5\u9700\u8981):\u6743\u9650\u6811 -> patch stubs -> \u91cd\u8dd1 Phase 3 -> [Phase 4](#phase-4--\u6743\u9650\u6811\u8fd8\u539f)
8. [ ] **Phase 5**:\u5408\u5e76\u4ea7\u51fa + \u62a5\u544a + `insert_assets` -> [Phase 5](#phase-5--\u5408\u5e76\u4e0e\u62a5\u544a)

---

## Phase 0 -- \u5206\u7c7b

\u62c9\u53d6\u5165\u53e3 HTML,**\u521b\u5efa `OUTDIR`**(\u52ff\u6539 skill \u5185 `scripts/`):

- **SPA**:\u7a7a\u58f3 + `<div id=app>` + chunk -> Phase 1-5
- **MPA**:SSR + `<form>`,\u65e0 endpoint bundle -> \u95e8\u7981 A \u540e:

```bash
python3 recon/spider_mpa.py <BASE_URL> <OUTDIR> [--cookie "session=..."] [--max 300] [--depth 5] [--exclude "logout|delete|destroy"]
```

\u4ea7\u51fa `forms.txt`,`links.txt`,`api_inline.txt`.SPA \u82e5 forms ~= 0 -> \u5207 Phase 1.

---

## Phase 1 -- \u9759\u6001

\u9075\u5b88 [\u811a\u672c\u4e0e\u95e8\u7981](#\u811a\u672c\u4e0e\u95e8\u7981) . [\u5de5\u5177\u4e0e\u8f93\u51fa\u7ea6\u675f](#\u5de5\u5177\u4e0e\u8f93\u51fa\u7ea6\u675f).

```bash
python3 recon/harvest_static.py <BASE_URL> <OUTDIR>
```

harvest:\u89e3\u6790 HTML script -> webpack/Vite manifest -> \u4e0b\u8f7d\u5168\u90e8 lazy chunk -> \u4ea7\u51fa `js/`,`api_static.txt`,`routes.txt`,`chunkmap.txt`.

```bash
wc -l OUTDIR/api_static.txt OUTDIR/routes.txt
ls OUTDIR/js | wc -l
```

- chunk \u6570 vs manifest:404 \u987b\u6539 harvest \u91cd\u8bd5,\u52ff\u624b\u5de5 curl \u9010\u4e2a chunk
- `api_static.txt` \u8fc7\u5c11 -> \u653e\u5bbd OUTDIR \u5185 endpoint \u6b63\u5219\u540e\u91cd\u8dd1(\u89c1 reference)

### Phase 1b -- \u53c2\u6570\u9006\u5411

path \u6765\u81ea Phase 1;\u53c2\u6570\u5b57\u6bb5\u987b\u5355\u72ec recon.grep \u89c4\u5219\u89c1 [\u5de5\u5177\u4e0e\u8f93\u51fa\u7ea6\u675f](#\u5de5\u5177\u4e0e\u8f93\u51fa\u7ea6\u675f).

**\u5b8c\u6210\u6807\u51c6**:\u91cd\u8981\u63a5\u53e3\u80fd\u7b54----\u5b57\u6bb5\u540d,\u4f20\u8f93\u4f4d\u7f6e,\u7c7b\u578b\u63a8\u65ad,\u662f\u5426\u5fc5\u586b,\u6837\u672c\u503c,\u7f6e\u4fe1\u5ea6.

#### 1b.0 -- \u4f20\u8f93\u5f62\u6001

| \u5f62\u6001 | \u53c2\u6570\u5728\u54ea | \u9759\u6001\u4f18\u5148\u770b |
|---|---|---|
| REST JSON | body + query | path \u951a\u70b9\u65c1 `(params\|data\|body)\s*:\s*\{` |
| GraphQL | `variables` | gql \u6a21\u677f,`$page: Int` |
| \u4f20\u7edf form | urlencoded | `<form>`,`FormData` |
| \u6587\u4ef6\u4e0a\u4f20 | multipart | `FormData.append` |
| \u8def\u5f84\u53c2\u6570 | `/user/:id` | \u8def\u7531\u8868 + `useParams` / `$route.params` |
| \u52a0\u5bc6/\u7b7e\u540d | \u5305\u8fdb `sign`/`data` | Hook \u52a0\u5bc6\u51fd\u6570\u5165\u53c2(reference D \u8282) |

\u4ea7\u51fa:\u6bcf\u63a5\u53e3\u6807\u6ce8 `transport: query|json|form|graphql|encrypted`.

#### 1b.1 -- \u951a\u70b9\u6269\u7a97

\u4ee5\u5df2\u77e5 path \u4e3a\u951a,\u6269\u7a97\u53e3\u627e\u7ec4\u5305\u5bf9\u8c61:

```bash
grep -n '"/api/user/list"' OUTDIR/js/*.js | head -20
grep -rhoaE '.{0,120}("/api[^"]+").{0,200}' OUTDIR/js/*.js | head -20
grep -rhoaE '(params|data|body|payload)\s*:\s*\{' OUTDIR/js/*.js | head -20
```

| \u5305\u88c5\u5c42 | \u53c2\u6570\u7ebf\u7d22 |
|---|---|
| axios \u5b9e\u4f8b | `data` / `params` |
| \u7edf\u4e00 request | \u62e6\u622a\u5668\u6ce8\u5165\u5168\u5c40\u5b57\u6bb5 |
| OpenAPI \u5ba2\u6237\u7aef | \u751f\u6210 method \u7b7e\u540d |
| React Query / SWR | hook \u7b2c\u4e8c\u53c2\u6570 |
| Vue composable | composable \u5165\u53c2 |

\u7c7b\u578b\u6b8b\u7559:`yup`/`zod`/rules,`Form.Item name=`,\u5185\u5d4c Swagger.

-> `param_candidates.json`:`{ path, fields[], source: "static-callsite", confidence }`

#### 1b.2 -- \u7ed1\u5b9a\u5c42

```
Form field -> onFinish/handleSubmit -> transform -> API payload
```

| \u7ed1\u5b9a\u6e90 | \u624b\u6cd5 |
|---|---|
| \u8868\u5355 submit | \u8ddf submit -> transform -> API |
| \u8868\u683c\u641c\u7d22 | `getFieldsValue()` -> `params` |
| \u8def\u7531 | `:id` / `?tab=` |
| \u62e6\u622a\u5668 | \u5168\u5c40 `tenantId`,\u5206\u9875,sign |
| \u679a\u4e3e select | `options` -> API \u679a\u4e3e\u503c |

DevTools call stack \u4ece `fetch`/`XHR.send` \u5f80\u4e0a\u8ffd\u7ec4\u5305\u51fd\u6570.

#### 1b.3 -- \u7ec4\u5305\u4e09\u95ee(!= Phase 2 \u9274\u6743\u4e09\u95e8)

| \u95ee | \u8981\u7b54\u4ec0\u4e48 |
|---|---|
| **\u7ec4\u88c5** | payload \u5728\u54ea build,transform \u75d5\u8ff9 |
| **\u6821\u9a8c** | required,pattern,enum |
| **\u4f20\u8f93** | path / query / body / multipart / \u5934 |

\u62e6\u622a\u5668\u95e8(Phase 2)\u987a\u5e26\u8bfb\u5168\u5c40\u6ce8\u5165\u5b57\u6bb5(Authorization,`X-Tenant-Id`,sign).

#### 1b.4 -- \u4e0e Phase 3 \u8854\u63a5

\u5019\u9009\u5b57\u6bb5\u6765\u81ea\u9759\u6001/\u7ed1\u5b9a\u5c42;**\u5fc5\u586b/\u53ef\u9009/\u6761\u4ef6\u4f9d\u8d56**\u987b Phase 3 \u53c2\u6570\u77e9\u9635 + diff + Phase 5 \u9519\u8bef\u53cd\u63a8.

---

## Phase 2 -- \u9274\u6743\u4e09\u9053\u95e8

\u5728 `OUTDIR/js/` grep(\u5e26 `head`),\u5199\u5165 `config.json`(\u914d\u65b9\u89c1 reference):

| \u95e8 | \u95ee\u9898 | \u5173\u952e\u8bcd |
|---|---|---|
| **\u6e32\u67d3\u95e8** | \u5982\u4f55\u5224\u65ad\u5df2\u767b\u5f55? | `isLogin`,`getToken`,Cookie/localStorage |
| **\u62e6\u622a\u5668\u95e8** | \u4ec0\u4e48\u89e6\u53d1\u8df3 `/login`? | `response_code`,`errno`,axios interceptor |
| **\u5185\u5bb9\u95e8** | \u83dc\u5355/\u6743\u9650\u4ece\u54ea\u6765? | `menu`,`permission`,`role`,`acl`,`routes` |

\u7981\u6b62\u628a localStorage \u952e\u540d\u5f53\u51ed\u636e----\u987b\u4ece chunk/\u8bf7\u6c42\u94fe\u786e\u8ba4.

**\u51fa\u53e3 = \u95e8\u7981 B**:\u7ed3\u8bba\u843d\u5230 `config.json`,\u5e76\u6539 `OUTDIR/runtime_harvest.js` / `preload.js`.

### Phase 2b -- API \u89c2\u5bdf(\u53ef\u9009)

\u7528 OUTDIR \u5185 `preload.js` \u786e\u8ba4\u4f1a\u8bdd\u952e\u540d,Authorization,\u5d4c\u5957 API URL:

| \u914d\u7f6e | \u4ea7\u51fa |
|---|---|
| `recordDetail: true` | `__API_RECON_DETAIL__` |
| `observe.xhrHeaders: true` | headers \u89c2\u5bdf |
| `extractUrlsFromResponse: true` | \u54cd\u5e94\u5185\u5b50 API |
| `observe.storageReads/cookieReads: true` | \u56de\u586b config |
| `neutralizeVueRouter: true` | `__API_RECON_ROUTES__` |

coverage \u6bcf\u8f6e\u5bfc\u51fa:`__API_RECON_LOG__`,`__API_RECON_DETAIL__`,`__API_RECON_ROUTES__`,`__API_RECON_OBSERVE__`.

---

## Phase 3 -- \u8fd0\u884c\u65f6

\u987b\u5df2\u8fc7\u95e8\u7981 B;\u9075\u5b88 [\u8fb9\u754c\u4e0e\u7981\u6b62](#\u8fb9\u754c\u4e0e\u7981\u6b62agent-\u5fc5\u8bfb--\u8fdd\u53cd\u5373\u8d8a\u754c) . \u65e0\u51ed\u636e mock \u7b56\u7565.

`config.json` \u8bbe\u7f6e `"runtimeMode": "depth" | "coverage" | "both"`(\u6a21\u677f\u89c1 reference).

### Hook \u4e0e stub(depth + coverage \u5171\u7528)

| \u5c42 | \u8303\u56f4 | \u76ee\u7684 |
|---|---|---|
| L1 \u7cbe\u786e | auth/\u6743\u9650/bootstrap stub | \u8fc7\u9996\u5c4f\u9274\u6743 |
| L2 \u8d1f\u5411\u4fee\u6b63 | \u6240\u6709 JSON \u54cd\u5e94 | \u672a\u767b\u5f55\u7801 -> \u6210\u529f |
| L3 \u515c\u5e95 | \u672a\u547d\u4e2d L1 \u7684 `/api` \u7b49 | \u7a7a\u6210\u529f\u4f53,\u6491\u5f00 UI |

- **depth**:fake auth + `forward` \u6539\u4e1a\u52a1\u7801 + `stubs`;\u904d\u5386 `routes`(hash/history);\u4ea7\u51fa `runtime_api.json`
- **coverage**:**document-start** \u6ce8\u5165 `preload.js`(CDP `addScriptToEvaluateOnNewDocument` \u6216 Userscript)

\u9a8c\u8bc1:`window.__API_RECON_PRELOAD__` \u5b58\u5728;\u4e1a\u52a1 path \u4e0d\u56de `/login`.

```bash
cd recon && npm install
node runtime_harvest.js config.json
```

### 3b -- coverage \u52a8\u6001\u679a\u4e3e(\u5fc5\u505a)

1. \u4e3b\u5bfc\u822a/\u4fa7\u680f -- \u6bcf\u9879\u70b9\u51fb,\u7b49\u7f51\u7edc 1-3s
2. Tab -- `role=tab`,`.ant-tabs-tab`
3. \u8868\u683c -- \u9996\u884c\u67e5\u770b/\u7f16\u8f91/\u8be6\u60c5
4. \u5de5\u5177\u680f -- \u5bfc\u51fa,\u7b5b\u9009,\u65b0\u5efa(**\u907f\u514d\u4e0d\u53ef\u9006\u5220\u9664**)
5. \u6bcf\u8fdb\u6a21\u5757 -- \u5408\u5e76 API/\u8def\u7531
6. SPA -- \u5bf9 `routes.txt` \u672a\u8986\u76d6 path \u53d7\u63a7 `pushState`(MPA \u7981\u6b62)

**\u53c2\u6570\u89e6\u53d1\u77e9\u9635**(\u5fc5\u505a):\u6bcf\u6a21\u5757\u6309\u64cd\u4f5c\u7c7b\u578b\u5404\u5f55\u4e00\u6b21,**diff \u591a\u6837\u672c**:

| \u64cd\u4f5c | \u901a\u5e38\u591a\u51fa\u7684\u53c2\u6570 |
|---|---|
| \u5217\u8868\u9996\u5c4f | \u5206\u9875 + \u9ed8\u8ba4\u7b5b\u9009 |
| \u70b9\u641c\u7d22 | keyword,filter |
| \u9ad8\u7ea7\u7b5b\u9009 | \u66f4\u591a optional |
| \u65b0\u5efa/\u7f16\u8f91 | \u5b8c\u6574 entity |
| \u6279\u91cf/\u5bfc\u51fa/\u6392\u5e8f | `ids[]`,`exportType`,`sortField` |

**stub \u4e0b outbound body/headers \u4ecd\u771f\u5b9e**----\u4ee5\u8bf7\u6c42\u4e3a\u51c6.\u5f55\u5236 -> `scan_raw.json`,`param_samples.json`,`api_detail.json`.

- **Vue**:`neutralizeVueRouter: true` + document-start preload
- **React**:`routes.txt` + \u4fa7\u680f\u70b9\u51fb + `pushState`
- **both**:\u5148 3a depth,\u518d 3b coverage

---

## Phase 4 -- \u6743\u9650\u6811\u8fd8\u539f

**\u89e6\u53d1**:\u6a21\u5757\u9875\u7a7a\u767d / \u6bcf\u8def\u7531\u4ec5 bootstrap(\u5982 locale)-> \u5185\u5bb9\u95e8\u672a\u8fc7.

| \u73b0\u8c61 | \u542b\u4e49 |
|---|---|
| \u8fdb\u58f3\u6210\u529f | \u6e32\u67d3\u95e8 + \u62e6\u622a\u5668\u95e8\u5df2\u8fc7 |
| \u4fa7\u680f\u7f3a\u9879/\u70b9\u51fb\u7a7a\u767d | stub shape \u6216\u6743\u9650\u7801\u4e0d\u5168 |
| \u6bcf\u8def\u7531 API \u76f8\u540c\u4e14\u6781\u5c11 | `v-if permission` \u672a\u901a\u8fc7 |
| `routes.txt` \u8fdc\u5c11\u4e8e bundle | \u987b\u4ece auth \u6a21\u5757\u8865\u5168 |

```bash
grep -rhoaE '"/api[^"]*(permission|perm|role|menu|acl)[^"]*"' OUTDIR/js/*.js | sort -u | head -30
grep -rhoaE 'userRouteAuth|getResultTree|routeMap|routeLink|menuList|authList' OUTDIR/js/*.js | head -20
```

\u5178\u578b\u94fe:`role_permissions`(flat codes)+ `permissions/all`(tree)-> `getResultTree` -> `userRouteAuth[CODE].url`.

```bash
python3 recon/extract_route_map.py recon/js recon/
python3 recon/build_perm_tree.py recon/js recon/ --config recon/config.json
```

\u4e2d\u95f4\u4ea7\u51fa:`route_map.json`,`userRouteAuth.json`,`permissions_tree.json`,`*_stub.json`,`perm_codes_all.txt`.

stub \u68c0\u67e5:\u5916\u5c42 `response_code` \u4e0e\u62e6\u622a\u5668\u95e8\u4e00\u81f4;flat codes \u4e0e tree \u5bf9\u9f50;`routes` \u8986\u76d6 `route_map` \u5168\u90e8 link.

\u66f4\u65b0 `config.json` \u540e**\u91cd\u8dd1 Phase 3**.\u5927\u578b SPA \u53ef\u8c03 `waitUntil`,`routeTimeout`,`perRouteMs`(\u89c1 reference A3/I \u8282).

---

## Phase 5 -- \u5408\u5e76\u4e0e\u62a5\u544a

### \u4ea7\u51fa\u8868

| \u6587\u4ef6 | \u9636\u6bb5 | \u5185\u5bb9 |
|---|---|---|
| `js/`,`api_static.txt`,`routes.txt`,`chunkmap.txt` | 1 | \u9759\u6001 bundle \u4e0e path |
| `param_candidates.json` | 1b | \u9759\u6001\u53c2\u6570\u5b57\u6bb5\u5019\u9009 |
| `config.json` | 2 | \u4e09\u9053\u95e8 + runtime \u914d\u7f6e |
| `runtime_api.json` | 3a | depth \u8be6\u7ec6\u5f55\u5236(\u542b WS/SSE) |
| `param_samples.json`,`scan_raw.json`,`api_detail.json` | 3b | \u591a\u6837\u672c,\u70b9\u51fb\u65e5\u5fd7,detail |
| `route_map.json` \u7b49 | 4 | \u6743\u9650\u6811\u4e2d\u95f4\u6587\u4ef6(\u82e5\u6267\u884c) |
| `params_merged.json` | 5 | \u5408\u5e76\u53c2\u6570\u5b57\u6bb5 + \u7f6e\u4fe1\u5ea6 |
| `api_merged.txt` | 5 | `METHOD /path [params] [static\|runtime\|both]` |
| `site_map.json` | 5 | \u8def\u7531,API,params,\u529f\u80fd\u70b9,\u5c40\u9650 |
| **insert_assets** | 5 | \u5c06\u6240\u6709\u670d\u52a1,\u7aef\u70b9\u8d44\u4ea7\u5199\u5165\u8d44\u4ea7\u5e93 |

### 5b -- \u53c2\u6570\u5408\u5e76

\u4ece `param_samples.json` diff,**\u65e0\u901a\u7528\u5408\u5e76\u811a\u672c**.\u7f6e\u4fe1\u5ea6\u89c4\u5219\u89c1 reference J7(\u9ad8/\u4e2d/\u4f4e/\u5f85\u89e6\u53d1).

### 5c -- \u9519\u8bef\u53cd\u63a8

\u6388\u6743\u8303\u56f4\u5185\u53ef\u53d1\u4e0d\u5b8c\u6574\u8bf7\u6c42\u8bfb 400(**\u5c5e\u53c2\u6570 recon,\u975e\u6f0f\u6d1e\u6d4b\u8bd5**):`field 'x' is required`,\u679a\u4e3e\u9519\u8bef\u7b49.\u6ce8\u610f `data` \u5305\u88c5,`variables`,\u52a0\u5bc6\u524d `bizData`.

\u62a5\u544a\u987b\u6ce8\u660e:runtimeMode,\u9759\u6001/\u8fd0\u884c\u65f6 API \u6570,\u53c2\u6570\u7f6e\u4fe1\u5ea6,\u672a\u8986\u76d6\u6a21\u5757,\u76f8\u5bf9\u53c2\u8003\u811a\u672c\u7684 `CHANGES.md` \u6458\u8981.

`site_map.json` \u5efa\u8bae\u7ed3\u6784:

```json
{
  "site": "https://example.com",
  "runtimeMode": "both",
  "appType": "vue-spa",
  "routeGuardStrategy": ["nav-neutralize", "L1-auth", "L2-patch", "forward"],
  "apisFromStatic": [],
  "apisFromRuntime": [],
  "apis": [],
  "params": [{ "method": "POST", "path": "/api/user/list", "transport": "json", "fields": [] }],
  "frontendRoutes": [],
  "routesVerifiedByClick": [],
  "featuresTriggered": [],
  "limitations": ""
}
```

\u66f4\u591a\u5b57\u6bb5\u4e0e grep \u914d\u65b9\u89c1 [reference.md](reference.md).

---

## \u901a\u7528\u8bf4\u660e

- **\u6846\u67b6\u65e0\u5173**:webpack/Vite/Angular lazy load \u65b9\u6cd5\u76f8\u540c
- **\u4f20\u8f93**:REST/JSON,GraphQL,WebSocket,SSE;gRPC-web \u4e0d\u5728\u8303\u56f4
- **SSR**:\u5ba2\u6237\u7aef fetch \u53ef\u5f55;RSC/Server Actions \u4e0d\u5b8c\u5168\u53ef\u679a\u4e3e
- **\u76f2\u533a**:JSVMP,WASM,HMAC/mTLS \u5f3a\u6821\u9a8c -> \u9759\u6001 + \u6807\u6ce8\u5c40\u9650
- **\u53c2\u6570\u76f2\u533a**:\u6761\u4ef6\u8054\u52a8,hidden params,WASM \u7ec4\u5305 -> \u300c\u5f85\u89e6\u53d1\u300d/\u300c\u4e0d\u53ef\u8fbe\u300d
- **\u9759\u6001\u662f\u5b89\u5168\u7f51**:runtime \u88ab\u6321\u65f6\u9759\u6001\u4ecd\u80fd\u679a\u4e3e endpoint

---

## \u9644\u52a0\u8d44\u6e90

- Grep \u914d\u65b9,`config.json` \u6a21\u677f,\u6392\u969c,Hook,\u53c2\u6570\u9006\u5411 J \u8282,site_map \u6a21\u677f:**[reference.md](reference.md)**
- \u53c2\u8003\u811a\u672c\u8def\u5f84\u89c1 [\u811a\u672c\u4e0e\u95e8\u7981](#\u811a\u672c\u4e0e\u95e8\u7981) \u8868
