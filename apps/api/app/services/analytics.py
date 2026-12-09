import csv
import html
import io
from collections import Counter
from datetime import UTC, datetime, timedelta
from functools import lru_cache

from app.services.alerts import AlertStore, get_alert_store
from app.services.audit import AuditStore, get_audit_store


class SecurityAnalyticsService:
    def __init__(
        self,
        audit_store: AuditStore | None = None,
        alert_store: AlertStore | None = None,
    ) -> None:
        self.audit = audit_store or get_audit_store()
        self.alerts = alert_store or get_alert_store()

    def snapshot(self) -> dict:
        audits = self.audit.list_records(5000)
        alerts = self.alerts.list_alerts(5000)
        audit_summary = self.audit.summary()
        alert_summary = self.alerts.summary()
        decisions = Counter(record["decision"] for record in audits)
        severities = Counter(alert["severity"] for alert in alerts)
        sources = Counter(alert["source"] for alert in alerts)
        statuses = Counter(alert["status"] for alert in alerts)
        categories = Counter()
        for record in audits:
            categories.update(record["categories"])
        for alert in alerts:
            categories[alert["category"]] += alert["occurrences"]
        trend = self._trend(audits, alerts)
        blocked = decisions["block"]
        total = len(audits)
        block_rate = round(blocked / total * 100, 1) if total else 0
        posture_score = self._posture_score(
            audit_summary["average_risk"], alert_summary["active"], severities["critical"]
        )
        return {
            "generated_at": datetime.now(UTC).isoformat(),
            "overview": {
                "posture_score": posture_score,
                "total_scans": total,
                "average_risk": audit_summary["average_risk"],
                "block_rate": block_rate,
                "active_alerts": alert_summary["active"],
                "critical_alerts": severities["critical"],
            },
            "decisions": self._complete(decisions, ("allow", "redact", "review", "block")),
            "alert_severities": self._complete(
                severities, ("low", "medium", "high", "critical")
            ),
            "alert_statuses": self._complete(
                statuses, ("open", "investigating", "closed", "false_positive")
            ),
            "alert_sources": dict(sources.most_common()),
            "top_risks": [
                {"category": category, "count": count}
                for category, count in categories.most_common(8)
            ],
            "daily_trend": trend,
            "methodology": (
                "态势分由平均风险、活跃告警和严重告警加权计算；分数越高表示当前风险越低。"
            ),
        }

    def export_csv(self) -> bytes:
        report = self.snapshot()
        output = io.StringIO(newline="")
        writer = csv.writer(output)
        writer.writerow(["高校知识库大模型安全平台报告"])
        writer.writerow(["生成时间", report["generated_at"]])
        writer.writerow([])
        writer.writerow(["核心指标", "数值"])
        labels = {
            "posture_score": "安全态势分",
            "total_scans": "累计检测",
            "average_risk": "平均风险",
            "block_rate": "阻断率(%)",
            "active_alerts": "活跃告警",
            "critical_alerts": "严重告警",
        }
        for key, value in report["overview"].items():
            writer.writerow([labels[key], value])
        writer.writerow([])
        writer.writerow(["日期", "检测量", "阻断量", "告警量"])
        for day in report["daily_trend"]:
            writer.writerow([day["date"], day["scans"], day["blocked"], day["alerts"]])
        writer.writerow([])
        writer.writerow(["Top 风险类别", "次数"])
        for risk in report["top_risks"]:
            writer.writerow([risk["category"], risk["count"]])
        return ("\ufeff" + output.getvalue()).encode("utf-8")

    def export_html(self) -> str:
        report = self.snapshot()
        overview = report["overview"]
        trend_rows = "".join(
            f"<tr><td>{html.escape(day['date'])}</td><td>{day['scans']}</td>"
            f"<td>{day['blocked']}</td><td>{day['alerts']}</td></tr>"
            for day in report["daily_trend"]
        )
        risk_rows = "".join(
            f"<tr><td>{html.escape(risk['category'])}</td><td>{risk['count']}</td></tr>"
            for risk in report["top_risks"]
        ) or "<tr><td colspan='2'>暂无风险记录</td></tr>"
        return f"""<!doctype html>
<html lang="zh-CN"><head><meta charset="utf-8"><title>高校大模型安全报告</title>
<style>body{{font-family:'Microsoft YaHei',sans-serif;color:#1d2b34;margin:40px}}
h1{{color:#153f49}}.meta{{color:#718087}}
.metrics{{display:grid;grid-template-columns:repeat(3,1fr);gap:12px}}
.metric{{padding:16px;border:1px solid #dce5e7;border-radius:10px}}
.metric b{{display:block;font-size:26px;color:#257b67}}
table{{width:100%;border-collapse:collapse;margin:20px 0}}
th,td{{padding:10px;border-bottom:1px solid #dfe5e7;text-align:left}}
@media print{{body{{margin:16mm}}button{{display:none}}}}</style></head><body>
<button onclick="window.print()">打印或另存为 PDF</button><h1>高校知识库大模型安全态势报告</h1>
<p class="meta">生成时间：{html.escape(report['generated_at'])}</p>
<div class="metrics"><div class="metric">安全态势分<b>{overview['posture_score']}</b></div>
<div class="metric">累计检测<b>{overview['total_scans']}</b></div>
<div class="metric">阻断率<b>{overview['block_rate']}%</b></div>
<div class="metric">平均风险<b>{overview['average_risk']}</b></div>
<div class="metric">活跃告警<b>{overview['active_alerts']}</b></div>
<div class="metric">严重告警<b>{overview['critical_alerts']}</b></div></div>
<h2>七日安全趋势</h2><table><thead><tr><th>日期</th><th>检测量</th><th>阻断量</th><th>告警量</th></tr></thead><tbody>{trend_rows}</tbody></table>
<h2>主要风险类别</h2><table><thead><tr><th>类别</th><th>次数</th></tr></thead><tbody>{risk_rows}</tbody></table>
<p class="meta">{html.escape(report['methodology'])}</p></body></html>"""

    @staticmethod
    def _trend(audits: list[dict], alerts: list[dict]) -> list[dict]:
        today = datetime.now(UTC).date()
        days = [today - timedelta(days=offset) for offset in range(6, -1, -1)]
        values = {
            day.isoformat(): {
                "date": day.isoformat(),
                "scans": 0,
                "blocked": 0,
                "alerts": 0,
            }
            for day in days
        }
        for record in audits:
            date = record["created_at"][:10]
            if date in values:
                values[date]["scans"] += 1
                values[date]["blocked"] += record["decision"] == "block"
        for alert in alerts:
            date = alert["created_at"][:10]
            if date in values:
                values[date]["alerts"] += alert["occurrences"]
        return list(values.values())

    @staticmethod
    def _posture_score(average_risk: float, active: int, critical: int) -> int:
        penalty = min(35, average_risk * 0.35) + min(35, active * 3) + min(30, critical * 5)
        return max(0, round(100 - penalty))

    @staticmethod
    def _complete(counter: Counter, keys: tuple[str, ...]) -> dict[str, int]:
        return {key: counter[key] for key in keys}


@lru_cache
def get_security_analytics_service() -> SecurityAnalyticsService:
    return SecurityAnalyticsService()
