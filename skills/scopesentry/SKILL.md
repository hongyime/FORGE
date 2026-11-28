---

## name: scopesentry-mcp
description: \u901a\u8fc7 ScopeSentry MCP \u7ba1\u7406\u5b89\u5168\u626b\u63cf\u5e73\u53f0(\u9879\u76ee,\u4efb\u52a1,\u6a21\u677f,\u8d44\u4ea7,\u8282\u70b9).\u5728\u7528\u6237\u63d0\u5230 ScopeSentry,MCP,API Key,\u626b\u63cf\u4efb\u52a1,\u8d44\u4ea7\u67e5\u8be2\u65f6\u4f7f\u7528.

# ScopeSentry MCP \u4f7f\u7528\u6307\u5357

\u9762\u5411**\u5df2\u90e8\u7f72 ScopeSentry \u5b9e\u4f8b**\u7684\u7528\u6237.\u901a\u8fc7 Cursor(\u6216\u5176\u4ed6 MCP \u5ba2\u6237\u7aef)\u8fde\u63a5\u5e73\u53f0,\u65e0\u9700\u672c\u5730\u6e90\u7801.

## 1. \u51c6\u5907\u5de5\u4f5c

### 1.1 \u786e\u8ba4\u670d\u52a1\u53ef\u8bbf\u95ee

- \u9ed8\u8ba4 Web \u754c\u9762:`http://<\u4e3b\u673a>`
- MCP \u7aef\u70b9:`http://<\u4e3b\u673a>/mcp`(\u82e5\u524d\u9762\u6709\u53cd\u5411\u4ee3\u7406\u6216\u524d\u7aef\u4ee3\u7406,\u4ee5\u5b9e\u9645 `/mcp` \u5730\u5740\u4e3a\u51c6)

### 1.2 \u521b\u5efa API Key

1. \u6d4f\u89c8\u5668\u767b\u5f55 ScopeSentry Web \u754c\u9762
2. \u8fdb\u5165 **API Key** \u7ba1\u7406\u9875\u521b\u5efa\u5bc6\u94a5(\u6216\u901a\u8fc7\u7ba1\u7406\u5458\u63d0\u4f9b\u7684\u63a5\u53e3\u521b\u5efa)
3. \u4fdd\u5b58\u8fd4\u56de\u7684 `ssk_...` \u5b57\u7b26\u4e32(**\u4ec5\u663e\u793a\u4e00\u6b21**)

### 1.3 \u914d\u7f6e Cursor MCP

Cursor -> Settings -> MCP -> \u6dfb\u52a0\u670d\u52a1\u5668:

```json
{
  "mcpServers": {
    "scopesentry": {
      "url": "http://<\u4f60\u7684\u4e3b\u673a>:8082/mcp",
      "headers": {
        "X-API-Key": "ssk_\u4f60\u7684\u5bc6\u94a5"
      }
    }
  }
}
```

\u4e5f\u53ef\u4f7f\u7528:`Authorization: Bearer ssk_\u4f60\u7684\u5bc6\u94a5`

\u914d\u7f6e\u5b8c\u6210\u540e\u91cd\u542f MCP \u6216\u91cd\u8f7d Cursor,\u786e\u8ba4\u5de5\u5177\u5217\u8868\u4e2d\u51fa\u73b0 `list_projects`,`list_assets` \u7b49.

---

## 2. \u5de5\u5177\u4e00\u89c8


| \u5de5\u5177                     | \u7528\u9014                |
| ---------------------- | ----------------- |
| `list_projects`        | \u6309\u6807\u7b7e\u5206\u7ec4\u7684\u9879\u76ee\u6811(\u542b\u9879\u76ee ID) |
| `list_projects_data`   | \u5206\u9875\u9879\u76ee\u5217\u8868,\u53ef\u6309\u540d\u79f0\u641c\u7d22     |
| `get_project`          | \u9879\u76ee\u8be6\u60c5              |
| `create_project`       | \u65b0\u5efa\u9879\u76ee              |
| `list_tasks`           | \u626b\u63cf\u4efb\u52a1\u5217\u8868            |
| `get_task`             | \u4efb\u52a1\u8be6\u60c5              |
| `list_scan_templates`  | \u626b\u63cf\u6a21\u677f\u5217\u8868            |
| `get_scan_template`    | \u6a21\u677f\u8be6\u60c5              |
| `list_plugin_modules`  | \u626b\u63cf\u6d41\u6c34\u7ebf\u6a21\u5757\u540d          |
| `list_plugins`         | \u53ef\u7528\u63d2\u4ef6(\u542b hash,\u9ed8\u8ba4\u53c2\u6570) |
| `create_scan_template` | \u521b\u5efa\u626b\u63cf\u6a21\u677f            |
| `create_scan_task`     | \u521b\u5efa\u626b\u63cf\u4efb\u52a1            |
| `list_assets`          | \u67e5\u8be2\u5404\u7c7b\u8d44\u4ea7(\u5206\u9875\u5217\u8868)       |
| `count_assets`         | \u7edf\u8ba1\u8d44\u4ea7\u6570\u91cf(`/api/assets/common/total`) |
| `get_asset_detail`     | \u8d44\u4ea7\u6216\u6f0f\u6d1e\u8be6\u60c5           |
| `add_asset_tag`        | \u4e3a\u8d44\u4ea7\u6dfb\u52a0\u6807\u7b7e           |
| `list_nodes`           | \u626b\u63cf\u8282\u70b9\u5217\u8868            |


\u5404\u5de5\u5177\u53c2\u6570\u4ee5 MCP \u5de5\u5177\u63cf\u8ff0(schema)\u4e3a\u51c6;`list_assets` / `count_assets` \u7684 search,filter \u8bed\u6cd5\u4e00\u81f4,\u67e5\u8be2\u8d44\u4ea7\u524d\u53ef\u5148\u9605\u8bfb `list_assets` description.

\u9700\u8981\u77e5\u9053\u300c\u5171\u591a\u5c11\u6761\u300d\u65f6\u7528 `count_assets`(\u5bf9\u5e94 Web \u5206\u9875\u603b\u6570\u63a5\u53e3),\u4e0d\u5fc5\u4e3a\u4e86\u6570\u603b\u6570\u53cd\u590d\u7ffb\u9875 `list_assets`.

---

## 3. \u5e38\u7528\u5de5\u4f5c\u6d41

### 3.1 \u6309\u9879\u76ee\u67e5\u8d44\u4ea7

\u5f53\u7528\u6237\u6216\u4e0a\u4e0b\u6587**\u5df2\u6709\u9879\u76ee\u6761\u4ef6**\u65f6,\u4f18\u5148\u5e26\u4e0a `filter.project` \u7f29\u5c0f\u8303\u56f4,\u907f\u514d\u8de8\u9879\u76ee\u6570\u636e\u8fc7\u591a\u5bfc\u81f4\u54cd\u5e94\u53d8\u6162.\u82e5\u65e0\u660e\u786e\u9879\u76ee,\u53ef\u4e0d\u5f3a\u5236\u52a0\u9879\u76ee\u7b5b\u9009.

1. `list_projects` \u6216 `list_projects_data` \u83b7\u53d6\u76ee\u6807\u9879\u76ee\u7684 **ObjectID**(`id` / `children[].value`)
2. `list_assets` \u4f20\u5165 `filter.project`(**\u5fc5\u987b\u662f ID,\u4e0d\u80fd\u5199\u9879\u76ee\u4e2d\u6587\u540d**)

```json
{
  "asset_type": "asset",
  "pageIndex": 1,
  "pageSize": 20,
  "search": "domain=^example.com",
  "filter": {
    "project": ["<\u9879\u76eeObjectID>"]
  }
}
```

### 3.2 \u521b\u5efa\u626b\u63cf\u4efb\u52a1

1. `list_nodes` \u83b7\u53d6\u5728\u7ebf\u8282\u70b9\u540d\u79f0
2. `list_scan_templates` \u6216 `create_scan_template` \u83b7\u53d6\u6a21\u677f **ObjectID**
3. `create_scan_task`:`name`,`node` \u5fc5\u586b,`template` \u586b\u6a21\u677f ID(\u4e0d\u80fd\u586b\u6a21\u677f\u540d)

**\u76ee\u6807\u6765\u6e90 `targetSource`(\u4e0e Web \u7aef\u4e00\u81f4):**

| targetSource | \u8bf4\u660e | \u5fc5\u586b\u53c2\u6570 |
| --- | --- | --- |
| `general` | \u76f4\u63a5\u8f93\u5165\u76ee\u6807 | `target` |
| `project` | \u4ece\u9879\u76ee\u8bfb\u53d6\u76ee\u6807 | `project`(\u9879\u76ee ObjectID \u6570\u7ec4) |
| `asset` | \u4ece Web \u8d44\u4ea7\u5e93\u641c\u7d22 | `search`;\u53ef\u9009 `project`,`filter`,`targetNumber` |
| `RootDomain` | \u4ece\u6839\u57df\u540d\u5e93\u641c\u7d22 | `search`;\u53ef\u9009 `project`,`filter`,`targetNumber` |
| `subdomain` | \u4ece\u5b50\u57df\u540d\u5e93\u641c\u7d22 | `search`;\u53ef\u9009 `project`,`filter`,`targetNumber` |
| `UrlScan` | \u4ece URL \u626b\u63cf\u7ed3\u679c\u641c\u7d22 | `search`;\u53ef\u9009 `project`,`filter`,`targetNumber` |
| `*Source`(\u5982 `subdomainSource`) | \u4ece\u8d44\u4ea7\u9875\u300c\u9009\u4e2d/\u641c\u7d22\u300d\u521b\u5efa | `targetTp=search` \u65f6\u7528 `search`;`targetTp=select` \u65f6\u7528 `targetIds` |

**\u793a\u4f8b -- \u76f4\u63a5\u626b\u6839\u57df\u540d:**

```json
{
  "name": "example-\u5b50\u57df\u540d\u6536\u96c6",
  "node": ["node-1"],
  "template": "<\u6a21\u677fObjectID>",
  "targetSource": "general",
  "target": "example.com\nfoo.com",
  "project": ["<\u9879\u76eeObjectID>"]
}
```

**\u793a\u4f8b -- \u4ece\u5b50\u57df\u540d\u5e93\u7eed\u626b(\u6309\u4e0a\u4e00\u4efb\u52a1\u540d\u7b5b\u9009):**

```json
{
  "name": "example-\u7aef\u53e3\u4e0e\u6f0f\u6d1e",
  "node": ["node-1"],
  "template": "<\u540e\u7eed\u6a21\u5757\u6a21\u677fObjectID>",
  "targetSource": "subdomain",
  "search": "task==\"example-\u5b50\u57df\u540d\u6536\u96c6\"",
  "project": ["<\u9879\u76eeObjectID>"]
}
```

### 3.3 \u6839\u57df\u540d\u5b8c\u6574\u4fe1\u606f\u6536\u96c6(\u63a8\u8350\u4e24\u9636\u6bb5)

\u5f53\u8f93\u5165\u4e3a**\u6839\u57df\u540d**\u4e14\u8981\u8fdb\u884c**\u5b8c\u6574\u4fe1\u606f\u6536\u96c6**\u65f6,\u5efa\u8bae\u5206\u4e24\u6b21\u626b\u63cf,\u4e0d\u8981\u4e00\u6b21\u8dd1\u5168\u6d41\u6c34\u7ebf.

**\u539f\u56e0:** \u5206\u5e03\u5f0f\u4efb\u52a1\u4ee5**\u5355\u4e2a\u76ee\u6807**\u4e3a\u5355\u4f4d\u5206\u53d1.\u6839\u57df\u540d\u4f5c\u4e3a\u76ee\u6807\u65f6,\u67d0\u8282\u70b9\u5206\u5230\u8be5\u6839\u57df\u540d\u540e,\u5728\u8be5\u8282\u70b9\u4e0a\u626b\u51fa\u7684\u5b50\u57df\u540d\u4e5f\u4f1a\u7ee7\u7eed\u5728\u8be5\u8282\u70b9\u6267\u884c\u540e\u7eed\u6a21\u5757,\u5bb9\u6613\u9020\u6210\u8d1f\u8f7d\u4e0d\u5747,\u901f\u5ea6\u6162,\u6613\u51fa\u9519.

**\u6700\u4f73\u5b9e\u8df5:**

1. **\u7b2c\u4e00\u9636\u6bb5 -- \u4ec5\u5b50\u57df\u540d\u6536\u96c6**
   - `targetSource`: `general`
   - `target`: \u6240\u6709\u6839\u57df\u540d(\u591a\u884c)
   - \u6a21\u677f:\u4ec5\u542f\u7528 `SubdomainScan`,`SubdomainSecurity`(\u5b50\u57df\u540d\u626b\u63cf + \u5b50\u57df\u540d\u63a5\u7ba1)
   - \u7528 `get_task` \u7b49\u5f85\u4efb\u52a1\u5b8c\u6210

2. **\u7b2c\u4e8c\u9636\u6bb5 -- \u540e\u7eed\u6a21\u5757**
   - `targetSource`: `subdomain`
   - `search`: `task=="<\u7b2c\u4e00\u9636\u6bb5\u4efb\u52a1\u540d\u79f0>"`(\u7cbe\u786e\u5339\u914d\u4efb\u52a1\u540d)
   - \u53ef\u9009 `project` \u7f29\u5c0f\u8303\u56f4
   - \u6a21\u677f:\u7aef\u53e3\u626b\u63cf,\u8d44\u4ea7\u6d4b\u7ed8,\u6f0f\u6d1e\u626b\u63cf\u7b49(\u53ef\u4e0d\u542b SubdomainScan)
   - \u5b50\u57df\u540d\u4f5c\u4e3a\u72ec\u7acb\u76ee\u6807\u5206\u53d1\u5230\u5404\u8282\u70b9,\u5e76\u884c\u6548\u7387\u66f4\u9ad8

\u4e5f\u53ef\u5728 Web \u754c\u9762\u300c\u5b50\u57df\u540d\u300d\u8d44\u4ea7\u9875\u6309\u4efb\u52a1\u540d\u7b5b\u9009\u540e,\u4f7f\u7528\u300c\u4ece\u5b50\u57df\u540d\u521b\u5efa\u4efb\u52a1\u300d,\u6548\u679c\u76f8\u540c.

```mermaid
flowchart LR
  A[\u6839\u57df\u540d\u5217\u8868] --> B[\u9636\u6bb51: general + SubdomainScan]
  B --> C[\u5b50\u57df\u540d\u5165\u5e93]
  C --> D[\u9636\u6bb52: subdomain + task==\u9636\u6bb51\u4efb\u52a1\u540d]
  D --> E[\u7aef\u53e3/\u8d44\u4ea7/\u6f0f\u6d1e\u7b49\u6a21\u5757]
```

### 3.4 \u521b\u5efa\u626b\u63cf\u6a21\u677f

1. `list_plugin_modules` -> \u6a21\u5757\u540d\u5217\u8868
2. `list_plugins`(\u53ef\u6309 `module` \u8fc7\u6ee4)-> \u5404\u63d2\u4ef6 `hash` \u4e0e\u9ed8\u8ba4 `parameter`
3. `create_scan_template`:\u7528 `modules` \u6307\u5b9a\u300c\u6a21\u5757 -> \u63d2\u4ef6 hash \u6570\u7ec4\u300d

---

## 4. \u8d44\u4ea7\u67e5\u8be2(`list_assets` / `count_assets`)

`count_assets` \u4e0e `list_assets` \u4f7f\u7528\u76f8\u540c\u7684 `asset_type`,`search`,`filter`,\u8fd4\u56de `{ "total": N }`,\u5bf9\u5e94 Web \u7aef `/api/assets/common/total`.

```json
{
  "asset_type": "subdomain",
  "search": "task==\"\u67d0\u4efb\u52a1\u540d\"",
  "filter": {"project": ["<\u9879\u76eeObjectID>"]}
}
```

**\u6027\u80fd\u5efa\u8bae(`list_assets` / `count_assets` \u901a\u7528):** \u6709\u9879\u76ee\u6761\u4ef6\u65f6\u4f18\u5148\u7528 `filter.project` \u7f29\u5c0f\u8303\u56f4;`search` \u4e2d\u5bf9\u5df2\u5efa\u7d22\u5f15\u5b57\u6bb5\u5c3d\u91cf\u7528 `==` \u5168\u7b49\u6216 `^` \u524d\u7f00\u5339\u914d(\u89c1 [4.3](#43-search-\u641c\u7d22\u8868\u8fbe\u5f0f)),\u907f\u514d\u5927\u9762\u79ef `=` \u6a21\u7cca\u67e5\u8be2\u62d6\u6162\u54cd\u5e94.\u65e0\u9879\u76ee\u4e0a\u4e0b\u6587\u65f6\u4e0d\u5f3a\u5236\u52a0\u9879\u76ee\u7b5b\u9009.

\u652f\u6301 `filter.project` \u7684\u7c7b\u578b\u89c1 [4.4](#44-filter-\u7cbe\u786e\u8fc7\u6ee4) \u8868\u683c.

### 4.1 \u8d44\u4ea7\u7c7b\u578b `asset_type`

`asset`,`RootDomain`,`subdomain`,`app`,`mp`,`UrlScan`,`SensitiveResult`,`DirScanResult`,`crawler`,`vulnerability`,`PageMonitoring`,`IPAsset`,`SubdomainTakerResult`

\u522b\u540d\u793a\u4f8b:`web`->asset,`vuln`->vulnerability,`ip`->IPAsset,`url`->UrlScan

### 4.2 \u53c2\u6570\u8bf4\u660e


| \u53c2\u6570                       | \u8bf4\u660e                                      |
| ------------------------ | --------------------------------------- |
| `pageIndex` / `pageSize` | \u5206\u9875,\u9ed8\u8ba4 1 / 20                            |
| `search`                 | \u641c\u7d22\u8868\u8fbe\u5f0f(\u89c1\u4e0b\u8282)                              |
| `filter`                 | \u7cbe\u786e\u8fc7\u6ee4 JSON(\u89c1\u4e0b\u8282)                          |
| `sort`                   | \u4ec5 UrlScan,DirScanResult \u652f\u6301\u6309 `length` \u6392\u5e8f |
| `sid`                    | \u4ec5 SensitiveResult:\u654f\u611f\u89c4\u5219\u540d\u79f0                |


`search` \u4e0e `filter` **\u53ef\u540c\u65f6\u4f7f\u7528**.

### 4.3 search \u641c\u7d22\u8868\u8fbe\u5f0f

\u81ea\u5b9a\u4e49 DSL(**\u4e0d\u662f SQL**):


| \u8fd0\u7b97\u7b26  | \u542b\u4e49   | \u7d22\u5f15 | \u793a\u4f8b                          |
| ---- | ---- | ---- | --------------------------- |
| `=`  | \u6a21\u7cca\u5339\u914d(regex) | \u4e0d\u8d70\u7d22\u5f15 | `domain=example`            |
| `==` | \u7cbe\u786e\u5339\u914d(\u5168\u7b49) | **\u8d70\u7d22\u5f15** | `port==443`                 |
| `!=` | \u6392\u9664   | -- | `port!="80"`                |
| `&&` | \u4e0e    | -- | `domain==example.com && port==443` |
| `||` | \u6216    | -- | `title=admin || body=login` |


**\u7d22\u5f15\u4e0e\u8fd0\u7b97\u7b26:** `domain`,`ip`,`port`,`title` \u7b49\u5b57\u6bb5\u5df2\u5efa\u7d22\u5f15,\u4f46\u4ec5 **`==` \u5168\u7b49** \u6216 **\u503c\u4ee5 `^` \u5f00\u5934\u7684\u524d\u7f00\u5339\u914d**(\u5982 `domain=^example.com`)\u80fd\u8d70\u7d22\u5f15;**`=` \u4f1a\u8f6c\u4e3a regex \u6a21\u7cca\u5339\u914d,\u65e0\u6cd5\u4f7f\u7528\u7d22\u5f15**,\u6570\u636e\u91cf\u5927\u65f6\u6613\u53d8\u6162.

**\u6240\u6709\u7c7b\u578b\u901a\u7528 search \u5b57\u6bb5:** `tag`,`task`(\u4efb\u52a1\u540d\u79f0),`rootDomain`

**project \u4e0d\u80fd\u5199\u5728 search \u91cc**(\u65e0\u6548\u6216\u4e0e `&&` \u7ec4\u5408\u65f6\u62a5\u9519).\u7b5b\u9879\u76ee\u8bf7\u7528 `filter.project`.

**\u5404\u7c7b\u578b\u5e38\u7528 search \u5b57\u6bb5:**


| asset_type           | \u5b57\u6bb5                                                                                  |
| -------------------- | ----------------------------------------------------------------------------------- |
| asset                | domain, ip, port, service, app, title, statuscode, icon, banner, type, body, header |
| RootDomain           | domain, icp, company                                                                |
| subdomain            | domain, ip, type, value                                                             |
| app                  | name, icp, company, category, description, url, apk                                 |
| mp                   | name, icp, company, category, description, url                                      |
| UrlScan              | url, input, source, resultId, type                                                  |
| SensitiveResult      | url, sname, body, info, md5                                                         |
| DirScanResult        | url, statuscode, redirect, length                                                   |
| vulnerability        | url, vulname, matched, request, response, level                                     |
| crawler              | url, method, body, resultId                                                         |
| PageMonitoring       | url, hash, diff, response                                                           |
| IPAsset              | ip, domain, port, service, webServer, app                                           |
| SubdomainTakerResult | domain, value, type, response                                                       |


**search \u793a\u4f8b:**

- `domain==www.example.com && port==443`(\u5168\u7b49,\u8d70\u7d22\u5f15)
- `domain=^example.com`(\u524d\u7f00\u5339\u914d,\u8d70\u7d22\u5f15)
- `ip==192.168.1.1`
- `task=="\u67d0\u4efb\u52a1\u540d"`
- `level==high`(vulnerability)
- `statuscode==200`(DirScanResult)

\u9700\u6a21\u7cca\u5305\u542b\u65f6\u518d\u7528 `=`,\u5982 `title=admin`(\u4e0d\u8d70\u7d22\u5f15,\u5b9c\u914d\u5408\u9879\u76ee\u7b49\u6761\u4ef6\u7f29\u5c0f\u8303\u56f4).

### 4.4 filter \u7cbe\u786e\u8fc7\u6ee4

JSON \u5bf9\u8c61:\u540c key \u591a\u4e2a\u503c\u4e3a **OR**,\u4e0d\u540c key \u4e3a **AND**.

**\u6709\u9879\u76ee\u6761\u4ef6\u65f6\u4f18\u5148\u7528 `project`:** \u82e5\u7528\u6237\u6216\u4e0a\u4e0b\u6587\u5df2\u660e\u786e\u9879\u76ee,\u4e14 asset_type \u652f\u6301 `project`,\u5e94\u5e26\u4e0a\u4ee5\u7f29\u5c0f\u8303\u56f4;\u65e0\u9879\u76ee\u4fe1\u606f\u65f6\u4e0d\u5f3a\u5236.


| filter key   | \u542b\u4e49       | \u53d6\u503c\u8bf4\u660e                                                     |
| ------------ | -------- | -------------------------------------------------------- |
| `project`    | \u6240\u5c5e\u9879\u76ee     | **ObjectID**,\u7528 `list_projects` / `list_projects_data` \u83b7\u53d6 |
| `task`       | \u6765\u6e90\u4efb\u52a1     | **\u4efb\u52a1\u540d\u79f0**,\u7528 `list_tasks` \u7684 `name`                         |
| `port`       | \u7aef\u53e3       | \u5982 `"443"`                                                |
| `service`    | \u670d\u52a1/\u534f\u8bae    | \u5982 `"https"`                                              |
| `app`        | \u5e94\u7528\u6307\u7eb9     | \u5982 `"Nginx"`                                              |
| `icon`       | \u56fe\u6807 hash  |                                                          |
| `statuscode` | HTTP \u72b6\u6001\u7801 | \u4e3b\u8981\u7528\u4e8e asset                                               |
| `status`     | \u72b6\u6001       | UrlScan/DirScan HTTP \u7801;\u6f0f\u6d1e/\u654f\u611f\u4fe1\u606f\u5904\u7406\u72b6\u6001                       |
| `level`      | \u6f0f\u6d1e\u7b49\u7ea7     | critical / high / medium / low / info                    |
| `type`       | \u7c7b\u578b       | \u5982\u5b50\u57df\u540d\u8bb0\u5f55\u7c7b\u578b A,CNAME                                         |
| `color`      | \u654f\u611f\u89c4\u5219\u989c\u8272   | SensitiveResult                                          |
| `sname`      | \u654f\u611f\u89c4\u5219\u540d    | SensitiveResult                                          |
| `tags`       | \u6807\u7b7e       |                                                          |


**\u5404\u7c7b\u578b\u53ef\u7528 filter key:**


| asset_type                            | filter key                                                      |
| ------------------------------------- | --------------------------------------------------------------- |
| asset                                 | project, port, service, app, icon, statuscode, type, task, tags |
| RootDomain                            | project, tags                                                   |
| subdomain                             | project, type, task, tags                                       |
| app / mp                              | project, tags                                                   |
| UrlScan                               | status, tags                                                    |
| DirScanResult                         | status, tags                                                    |
| SensitiveResult                       | status, color, sname, tags                                      |
| crawler                               | project, task, tags                                             |
| vulnerability                         | project, level, status, task, tags                              |
| PageMonitoring / SubdomainTakerResult | tags                                                            |
| IPAsset                               | project, port, service, app                                     |


**filter \u793a\u4f8b:**

```json
{"project": ["<\u9879\u76eeObjectID>"], "port": ["443"]}
```

**\u7ec4\u5408\u67e5\u8be2\u793a\u4f8b:**

```json
{
  "asset_type": "asset",
  "search": "domain=^baidu && port==443",
  "filter": {"project": ["<\u9879\u76eeObjectID>"]},
  "pageIndex": 1,
  "pageSize": 10
}
```

**\u6ce8\u610f:**

- \u6709\u9879\u76ee\u6761\u4ef6\u65f6\u4f18\u5148\u5e26 `filter.project`(\u652f\u6301\u65f6);\u65e0\u9879\u76ee\u4e0a\u4e0b\u6587\u53ef\u4e0d\u5f3a\u5236
- `filter.project` \u52ff\u586b\u9879\u76ee\u663e\u793a\u540d\u79f0
- \u5df2\u77e5\u503c\u7528 `==`,\u524d\u7f00\u7528 `^`;\u907f\u514d\u5bf9\u5927\u8868\u6ee5\u7528 `=` \u6a21\u7cca\u5339\u914d
- UrlScan \u7684 HTTP \u72b6\u6001\u7528 `filter.status`;DirScanResult \u53ef\u5728 search \u4e2d\u7528 `statuscode==200`
- SensitiveResult \u6309\u89c4\u5219\u540d:`search` \u7528 `sname=\u89c4\u5219\u540d`,\u6216 `filter.sname`

### 4.5 \u6392\u5e8f sort

\u4ec5 **UrlScan**,**DirScanResult** \u652f\u6301:

```json
{"length": "ascending"}
```

\u5176\u4ed6\u7c7b\u578b\u5ffd\u7565 `sort`,\u6309\u65f6\u95f4\u9ed8\u8ba4\u6392\u5e8f.

---

## 5. \u626b\u63cf\u6a21\u677f\u6a21\u5757\u540d

`TargetHandler`,`SubdomainScan`,`SubdomainSecurity`,`PortScanPreparation`,`PortScan`,`PortFingerprint`,`AssetMapping`,`AssetHandle`,`URLScan`,`WebCrawler`,`URLSecurity`,`DirScan`,`VulnerabilityScan`,`PassiveScan`

---

## 6. \u6545\u969c\u6392\u67e5


| \u73b0\u8c61        | \u5904\u7406                                                 |
| --------- | -------------------------------------------------- |
| MCP \u65e0\u5de5\u5177   | \u68c0\u67e5 URL,API Key,ScopeSentry \u662f\u5426\u8fd0\u884c                    |
| 401 / 403 | \u91cd\u65b0\u521b\u5efa\u6216\u66f4\u6362 API Key                                    |
| \u8d44\u4ea7\u67e5\u4e0d\u5230     | \u786e\u8ba4 `filter.project` \u4e3a ObjectID;\u52ff\u5728 search \u5199 project |
| \u6a21\u677f/\u4efb\u52a1\u521b\u5efa\u5931\u8d25 | `template` \u5fc5\u987b\u662f\u6a21\u677f ObjectID;`node` \u586b\u5728\u7ebf\u8282\u70b9\u540d            |
| \u67e5\u8be2\u5f88\u6162/\u5361\u4f4f   | \u6709\u9879\u76ee\u65f6\u52a0 `filter.project`;search \u5bf9\u5df2\u7d22\u5f15\u5b57\u6bb5\u6539\u7528 `==` \u6216 `^` \u524d\u7f00,\u5c11\u7528 `=`;\u7f29\u5c0f `pageSize` |


---

