# CyberCensus 插件开发规范（第三方接入指南）

CyberCensus 的数据面与判定面是分离的：**插件只负责"找"候选，不负责"信"**——任何源吐出的候选一律回判定引擎走同一套 A/B/C 证据评级。这意味着接入新数据源不会引入误报风险，也无需碰判定逻辑一行代码。

两类插件接口：

| 接口 | 用途 | 注册表 |
|---|---|---|
| `PivotSource` | 关联扩展：用锚点反查候选域名 | `pivots.PIVOT_REGISTRY` |
| `AppSource` | APP 发现：按单位名查应用商店 | `pivots.APP_REGISTRY` |

---

## 1. PivotSource：关联源插件

### 1.1 接口约定

```python
# pivots.py
class PivotSource(object):
    name = "my-pivot"       # 唯一 ID（英文短横线）
    label = "我的关联源"     # 界面/关于窗口显示名
    available = True         # False = 需要账号/凭据；CyberCensus 不内置凭据

    def discover(self, ctx):
        """ctx 是引擎实例。返回候选列表：
        [(子来源标签, 域名), ...] 或 [(子来源标签, (域名, 说明)), ...]
        """
        return []

PIVOT_REGISTRY.register(MyPivot)   # 导入即注册
```

**候选可靠性标注**：候选只能以"线索"身份进入判定流程。如果来源本身有权威性（如证书透明度日志），在 `discover` 返回的"说明"里写明依据（如 `crt.sh 同证书主体`），判定引擎会作为弱锚点证据参与评级——但永远不会因为"某插件说它是"就直接确认。

### 1.2 ctx 可用的引擎能力

| 属性/方法 | 说明 |
|---|---|
| `ctx.domains` | 已验证的锚点域名集合 |
| `ctx.anchor` | 锚点字典：`orgs`（单位名写法）、`beian`（备案号）、`cert_orgs`、`emails`、`credit_codes`、`site_codes`、`verify_tokens`… |
| `ctx.names` | 用户输入的单位名称列表 |
| `ctx.input_ips` / `ctx.asn_netblocks` | 输入 IP / ASN 宣告网段 |
| `ctx._stopped` | 停止标志：长循环里检查，响应 Ctrl+C/停止按钮 |
| `cybercensus.crt_by_org(org)` | crt.sh 精确反查（带缓存） |
| `cybercensus.log(msg, level)` | 写运行日志（level: `#/+/!/`） |

### 1.3 规范要求

1. **被动优先**：`discover` 内不要对目标发主动请求（端口扫描/暴力枚举）。查询第三方数据库（crt.sh、DNS 历史、网页公开页）不算触碰目标。
2. **超时与节流**：每次外部请求都要 `timeout`，整体控制在秒级；候选去重后返回，不要把 `ctx.domains` 里已有的域再吐回来。
3. **错误兜底**：任何异常自己 `try/except`，返回空列表而不是抛出——单个源挂掉不能影响整轮扫描。
4. **凭据**：需要 API Key 的源把 `available = False`，从环境变量/`config.json` 自行读取；CyberCensus 永不内置第三方凭据。
5. **合规**：不实现验证码绕过、不抓取需登录的数据。

### 1.4 最小可用示例

```python
# my_pivot.py —— 放到 CyberCensus 目录，或作为独立包 pip 安装后在引擎里 import
from pivots import PIVOT_REGISTRY, PivotSource
import cybercensus
import urllib.request, json

class ShodanHistoryPivot(PivotSource):
    name = "shodan-history"
    label = "Shodan 历史解析反查"
    available = False          # 需要自己的 API Key

    def discover(self, ctx):
        key = os.environ.get("SHODAN_API_KEY", "")
        if not key:
            return []
        out = []
        for org in list(ctx.anchor["orgs"])[:3]:
            try:
                url = ("https://api.shodan.io/shodan/host/search"
                       "?key=%s&query=org:%s" % (key, urllib.parse.quote(org)))
                with urllib.request.urlopen(url, timeout=15) as r:
                    data = json.load(r)
                for hit in data.get("matches", []):
                    for h in hit.get("hostnames", []):
                        out.append(("shodan-org", (h, "Shodan org 反查")))
            except Exception:
                continue
        return out

PIVOT_REGISTRY.register(ShodanHistoryPivot)
```

启用方式：把文件放到 CyberCensus 目录（exe 同目录/源码根目录），在 `pivots.py` 末尾 `import my_pivot`，或自定义入口里注册。关于窗口的"关联源"清单会自动显示新源。

### 1.5 离线测试脚手架

```python
# test_my_pivot.py
import unittest
from my_pivot import ShodanHistoryPivot

class TestMyPivot(unittest.TestCase):
    def test_returns_candidates(self):
        ctx = FakeEngine()                       # 仿 ctx.domains/anchor 的假引擎
        p = ShodanHistoryPivot()
        p._fetch = lambda q: [{"hostnames": ["a.example.com"]}]   # mock 网络
        cands = p.discover(ctx)
        self.assertTrue(all(isinstance(c, tuple) for c in cands))

    def test_never_repeats_anchor_domains(self):
        ...  # 候选不得包含 ctx.domains 已有域名
```

原则：**测试 mock 网络层，不 mock 判定层**——候选格式错了宁可让测试红，也别让脏候选流进判定引擎。

---

## 2. AppSource：APP 发现插件

```python
class AppSource(object):
    name = "my-appstore"
    label = "我的应用商店"
    available = True

    def search(self, keyword, limit=10):
        """返回 [(应用名, 开发者/卖家, bundle_id, 归属依据), ...]"""
        return []

APP_REGISTRY.register(MyAppStore)
```

归属依据（第 4 列）会进报告的"归属依据"列，写清楚判定理由（如"开发者字段=XX集团"），供人工复核。

---

## 3. 指纹库扩充（fingerprint.json）

Web 指纹不写代码，改仓库根目录/程序目录的 `fingerprint.json`：

```json
{
  "fingerprints": [
    {
      "name": "自定义OA系统",
      "markers": ["myoa.example.com/static", "MyOA-Portal"],
      "risky": "该 OA 历史存在未授权文件上传（仅提示，不执行 POC）",
      "disable": false
    }
  ]
}
```

规则：
- `markers` 全部按**小写包含**匹配（页面正文前 60KB + Server/X-Powered-By 头）；
- `name` 与内置指纹同名时**覆盖**内置特征；`disable: true` 可停用内置指纹；
- `risky` 会写进报告的"风险提示"章节——CyberCensus 只提示漏洞家族，**永不执行 POC**；
- 每轮扫描启动时自动加载，文件损坏/条目非法会跳过并记日志，回退内置库。

---

## 4. 证据链结构化导出（消费端规范）

每轮扫描输出 `<outdir>/cybercensus_<ts>_stix.jsonl`，每行一个 STIX 2.1 风格对象：

```json
{
  "type": "observed-data",
  "spec_version": "2.1",
  "cybercensus:confidence": "confirmed",
  "cybercensus:scope": "in-scope",
  "pattern": "[domain-name:value = 'oa.example.com'] OR [ipv4-addr:value = '1.2.3.4']",
  "observations": {
    "url": "https://oa.example.com", "host": "oa.example.com", "ip": "1.2.3.4",
    "ipv6": [], "port": "443", "title": "XX集团-OA", "asn": "AS4134", "beian": "..."
  },
  "evidence": [
    { "type": "cert-org-match", "weight": "A", "value": "XX集团有限公司", "label": "证书O=一致" },
    { "type": "footer-authority-match", "weight": "B", "value": "XX集团有限公司", "label": "页脚单位一致" }
  ],
  "relationship": { "relationship_type": "belongs-to", "target": ["XX集团有限公司"], "strength": "strong" }
}
```

消费建议：
- **SIEM 告警**：`cybercensus:confidence == "confirmed"` 且 `relationship.strength == "strong"` 的行可作为高置信 IOC 入库；
- **误报回溯**：`evidence[].type` 是稳定类型码（`_EVIDENCE_TYPE_MAP`），按类型统计误报来源，反哺锚点/规则改进；
- **增量对比**：相邻两轮 JSONL 取差集 = 新增资产（`--watch`/Webhook 内部就是这么做的）。

---

## 5. 合规红线（接入任何数据源前必读）

- 不实现验证码/风控绕过；
- 不抓取需要登录凭据的数据；
- 被动源不得对目标发起请求；主动能力只存在于引擎的授权模式中；
- 候选是线索不是结论——**任何绕过判定引擎直接把候选标"确认"的做法都视为违反本规范**。
