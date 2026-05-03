import logging
import hashlib
import json
import traceback as traceback_module
from datetime import timedelta
from html import escape

from odoo import _, api, fields, models
from odoo.exceptions import ValidationError

_logger = logging.getLogger(__name__)

DEFAULT_ALERT_THRESHOLD = 3


class SystemErrorLog(models.Model):
    _name = "system.error.log"
    _description = "System Error Log"
    _order = "create_date desc"

    name = fields.Char(string="Error Summary", required=True)
    error_type = fields.Char(string="Exception Type", index=True)
    traceback = fields.Text(string="Traceback")
    traceback_html = fields.Html(string="Formatted Traceback", compute="_compute_traceback_html")
    user_id = fields.Many2one("res.users", string="User", index=True)
    request_path = fields.Char(string="Request Path")
    request_method = fields.Char(string="Request Method")
    request_params = fields.Text(string="Request Parameters")
    user_agent = fields.Char(string="User Agent")
    ip_address = fields.Char(string="IP Address")
    fingerprint = fields.Char(string="Fingerprint", index=True)
    occurrence_count = fields.Integer(string="Occurrences", default=1)
    first_seen = fields.Datetime(string="First Seen", default=fields.Datetime.now, index=True)
    last_seen = fields.Datetime(string="Last Seen", default=fields.Datetime.now, index=True)
    resolved = fields.Boolean(string="Resolved", default=False, index=True)
    ignored = fields.Boolean(string="Ignored", default=False, index=True)
    resolved_by = fields.Many2one("res.users", string="Resolved By")
    resolved_date = fields.Datetime(string="Resolved Date")
    resolution_hours = fields.Float(
        string="Resolution Hours", compute="_compute_resolution_hours", readonly=True
    )
    status_display = fields.Selection(
        [
            ("unresolved", "Unresolved"),
            ("resolved", "Resolved"),
            ("ignored", "Ignored"),
        ],
        string="Status",
        compute="_compute_status_display",
    )
    is_critical = fields.Boolean(string="Critical", default=False, index=True)
    notes = fields.Text(string="Notes")

    @api.depends("traceback")
    def _compute_traceback_html(self):
        for record in self:
            text = record.traceback or ""
            record.traceback_html = "<pre style='white-space: pre-wrap;'>%s</pre>" % escape(text)

    @api.depends("create_date", "resolved_date", "resolved")
    def _compute_resolution_hours(self):
        for record in self:
            if record.resolved and record.create_date and record.resolved_date:
                elapsed = record.resolved_date - record.create_date
                record.resolution_hours = max(0.0, elapsed.total_seconds() / 3600.0)
            else:
                record.resolution_hours = 0.0

    @api.depends("resolved", "ignored")
    def _compute_status_display(self):
        for record in self:
            if record.ignored:
                record.status_display = "ignored"
            elif record.resolved:
                record.status_display = "resolved"
            else:
                record.status_display = "unresolved"

    def action_mark_resolved(self):
        self.write(
            {
                "resolved": True,
                "ignored": False,
                "resolved_by": self.env.user.id,
                "resolved_date": fields.Datetime.now(),
            }
        )

    def action_mark_unresolved(self):
        self.write(
            {
                "resolved": False,
                "resolved_by": False,
                "resolved_date": False,
            }
        )

    def action_mark_ignored(self):
        self.write({"ignored": True})

    def action_mark_unignored(self):
        self.write({"ignored": False})

    def get_url(self):
        self.ensure_one()
        base_url = self.env["ir.config_parameter"].sudo().get_param("web.base.url")
        return "%s/web#id=%s&model=system.error.log&view_type=form" % (base_url, self.id)

    def action_resend_alert(self):
        template = self.env.ref("system_error_logger.email_template_error_alert")
        recipients = self._get_alert_recipients()
        if not recipients:
            return False
        email_to = ",".join(recipients)
        for record in self:
            template.send_mail(record.id, force_send=False, email_values={"email_to": email_to})
        return True

    @api.model
    def _get_alert_recipients(self):
        configured = (
            self.env["ir.config_parameter"].sudo().get_param("system_error_logger.alert_emails", "") or ""
        )
        recipients = [email.strip() for email in configured.replace(";", ",").split(",") if email.strip()]
        if recipients:
            return recipients

        try:
            admin_group = self.env.ref("system_error_logger.group_error_logger_admin")
        except ValueError:
            admin_group = self.env.ref("base.group_system")
        return [email for email in admin_group.users.mapped("email") if email]

    @api.model
    def _filtered_error_types(self):
        raw = (
            self.env["ir.config_parameter"].sudo().get_param("system_error_logger.alert_error_types", "") or ""
        )
        return {value.strip() for value in raw.split(",") if value.strip()}

    @api.model
    def _is_alert_critical_only(self):
        return (
            self.env["ir.config_parameter"].sudo().get_param("system_error_logger.alert_critical_only", "False")
            == "True"
        )

    @api.model
    def _get_alert_threshold(self):
        raw_value = self.env["ir.config_parameter"].sudo().get_param(
            "system_error_logger.alert_threshold", str(DEFAULT_ALERT_THRESHOLD)
        )
        try:
            threshold = int(raw_value)
        except (TypeError, ValueError):
            threshold = DEFAULT_ALERT_THRESHOLD
        return max(1, threshold)

    @api.model
    def _should_store_request_params(self):
        return (
            self.env["ir.config_parameter"].sudo().get_param("system_error_logger.log_request_params", "True")
            == "True"
        )

    @api.model
    def _mask_sensitive_data(self, value):
        sensitive_keys = {
            "password",
            "passwd",
            "token",
            "csrf_token",
            "authorization",
            "auth",
            "secret",
            "api_key",
            "access_token",
        }

        if isinstance(value, dict):
            cleaned = {}
            for key, item in value.items():
                key_text = str(key).lower()
                if key_text in sensitive_keys or "password" in key_text or "token" in key_text:
                    cleaned[key] = "***MASKED***"
                else:
                    cleaned[key] = self._mask_sensitive_data(item)
            return cleaned

        if isinstance(value, list):
            return [self._mask_sensitive_data(item) for item in value]

        if isinstance(value, tuple):
            return tuple(self._mask_sensitive_data(item) for item in value)

        return value

    @api.model
    def _build_fingerprint(self, exception, traceback_text):
        signature = "%s|%s|%s" % (
            exception.__class__.__name__,
            str(exception)[:300],
            traceback_text.splitlines()[-5:],
        )
        return hashlib.sha1(signature.encode("utf-8")).hexdigest()

    @api.model
    def create_from_exception(self, exception, request=None, env=None):
        """Create an error log entry from an exception object."""
        current_env = env or self.env
        now = fields.Datetime.now()
        traceback_text = "".join(
            traceback_module.format_exception(type(exception), exception, exception.__traceback__)
        )
        fingerprint = self._build_fingerprint(exception, traceback_text)

        existing = self.sudo().search(
            [
                ("fingerprint", "=", fingerprint),
                ("resolved", "=", False),
                ("ignored", "=", False),
            ],
            limit=1,
            order="last_seen desc",
        )

        vals = {
            "name": (str(exception) or exception.__class__.__name__)[:100],
            "error_type": exception.__class__.__name__,
            "traceback": traceback_text,
            "fingerprint": fingerprint,
            "last_seen": now,
            "is_critical": exception.__class__.__name__
            in {"AccessError", "MissingError", "UserError", "ValidationError"}
            is False,
        }

        if not existing:
            vals["first_seen"] = now
            vals["occurrence_count"] = 1

        if request:
            httprequest = getattr(request, "httprequest", None)
            if httprequest:
                vals.update(
                    {
                        "request_path": httprequest.path,
                        "request_method": httprequest.method,
                        "user_agent": getattr(httprequest.user_agent, "string", ""),
                        "ip_address": httprequest.remote_addr,
                    }
                )

            params = getattr(request, "params", None) or {}
            if params and self._should_store_request_params():
                safe_params = self._mask_sensitive_data(params)
                vals["request_params"] = json.dumps(safe_params, default=str, ensure_ascii=True)[:5000]

        if current_env and current_env.user and current_env.user.exists():
            vals["user_id"] = current_env.user.id

        if existing:
            update_vals = {
                "last_seen": now,
                "occurrence_count": existing.occurrence_count + 1,
            }
            for field_name in ("request_path", "request_method", "request_params", "ip_address", "user_agent"):
                if vals.get(field_name):
                    update_vals[field_name] = vals[field_name]
            existing.write(update_vals)
            return existing

        record = self.sudo().create(vals)
        record._send_immediate_alert_if_needed()
        return record

    def _send_immediate_alert_if_needed(self):
        self.ensure_one()
        recipients = self._get_alert_recipients()
        if not recipients:
            return

        if self._is_alert_critical_only() and not self.is_critical:
            return

        allowed_types = self._filtered_error_types()
        if allowed_types and self.error_type not in allowed_types:
            return

        threshold = self._get_alert_threshold()
        since = fields.Datetime.now() - timedelta(hours=1)
        count_last_hour = self.search_count(
            [
                ("create_date", ">=", since),
                ("resolved", "=", False),
                ("ignored", "=", False),
            ]
        )

        if not self.is_critical and count_last_hour < threshold:
            return

        template = self.env.ref("system_error_logger.email_template_error_alert")
        template.send_mail(self.id, force_send=False, email_values={"email_to": ",".join(recipients)})

    @api.model
    def send_alert_emails(self):
        """Cron: send alert emails for unresolved recent errors."""
        now = fields.Datetime.now()
        since = now - timedelta(hours=1)

        threshold = self._get_alert_threshold()
        critical_only = self._is_alert_critical_only()
        allowed_types = self._filtered_error_types()

        domain = [
            ("create_date", ">=", since),
            ("resolved", "=", False),
            ("ignored", "=", False),
        ]
        if critical_only:
            domain.append(("is_critical", "=", True))
        if allowed_types:
            domain.append(("error_type", "in", list(allowed_types)))

        errors = self.search(domain, order="create_date desc")
        critical_errors = errors.filtered("is_critical")
        if len(errors) < threshold and not critical_errors:
            return

        recipients = self._get_alert_recipients()
        if not recipients:
            _logger.info("System Error Logger: no alert recipients configured")
            return

        template = self.env.ref("system_error_logger.email_template_error_alert")
        email_to = ",".join(recipients)
        for error in (critical_errors or errors[:20]):
            template.send_mail(error.id, force_send=False, email_values={"email_to": email_to})

    @api.model
    def cleanup_old_logs(self):
        retention_days = int(
            self.env["ir.config_parameter"].sudo().get_param("system_error_logger.retention_days", "180")
        )
        if retention_days <= 0:
            return

        cutoff = fields.Datetime.now() - timedelta(days=retention_days)
        old_logs = self.sudo().search([("create_date", "<", cutoff)])
        if old_logs:
            old_logs.unlink()


class SystemErrorDashboard(models.TransientModel):
    _name = "system.error.dashboard"
    _description = "System Error Dashboard"

    date_from = fields.Date(string="From", required=True, default=lambda self: fields.Date.today() - timedelta(days=7))
    date_to = fields.Date(string="To", required=True, default=fields.Date.today)

    total_errors = fields.Integer(string="Total Errors", compute="_compute_stats")
    unresolved_errors = fields.Integer(string="Unresolved", compute="_compute_stats")
    critical_errors = fields.Integer(string="Critical", compute="_compute_stats")
    errors_last_24h = fields.Integer(string="Errors (Last 24h)", compute="_compute_stats")
    avg_resolution_time = fields.Char(string="Avg. Resolution Time", compute="_compute_stats")
    top_error_type = fields.Char(string="Top Error Type", compute="_compute_stats")
    most_frequent_errors_html = fields.Html(
        string="Most Frequent Errors", compute="_compute_stats", sanitize=False
    )
    trend_chart_html = fields.Html(string="Error Trends", compute="_compute_stats", sanitize=False)

    recent_error_ids = fields.Many2many("system.error.log", compute="_compute_recent_errors")

    @api.depends("date_from", "date_to")
    def _compute_stats(self):
        for record in self:
            domain = record._date_domain()
            record.total_errors = self.env["system.error.log"].search_count(domain)
            record.unresolved_errors = self.env["system.error.log"].search_count(
                domain + [("resolved", "=", False), ("ignored", "=", False)]
            )
            record.critical_errors = self.env["system.error.log"].search_count(domain + [("is_critical", "=", True)])
            record.errors_last_24h = self.env["system.error.log"].search_count(
                [("create_date", ">=", fields.Datetime.now() - timedelta(hours=24))]
            )

            grouped_types = self.env["system.error.log"].read_group(
                domain,
                ["id:count"],
                ["error_type"],
                limit=200,
            )
            top_group = max(grouped_types, key=lambda row: row.get("id_count", 0), default=None)
            record.top_error_type = top_group["error_type"] if top_group and top_group.get("error_type") else "N/A"

            resolved_logs = self.env["system.error.log"].search(
                domain + [("resolved", "=", True), ("resolved_date", "!=", False)],
                limit=5000,
            )
            if resolved_logs:
                total_hours = sum(resolved_logs.mapped("resolution_hours"))
                avg_hours = total_hours / len(resolved_logs)
            else:
                avg_hours = 0.0
            if avg_hours >= 24:
                record.avg_resolution_time = "%.1f d" % (avg_hours / 24.0)
            else:
                record.avg_resolution_time = "%.1f h" % avg_hours

            grouped_types = sorted(grouped_types, key=lambda row: row.get("id_count", 0), reverse=True)
            if grouped_types:
                total_type_count = sum(row.get("id_count", 0) for row in grouped_types) or 1
                top_rows = grouped_types[:4]
                remaining_count = sum(row.get("id_count", 0) for row in grouped_types[4:])
                if remaining_count:
                    top_rows.append({"error_type": "Other", "id_count": remaining_count})

                palette = ["#c62828", "#ef6c00", "#f9a825", "#ad1457", "#607d8b"]
                donut_segments = []
                legend_rows = []
                running = 0.0
                for index, row in enumerate(top_rows):
                    label = row.get("error_type") or "Unknown"
                    count = int(row.get("id_count", 0) or 0)
                    ratio = (count / total_type_count) * 100.0
                    color = palette[index % len(palette)]
                    bar_width = max(8.0, min(100.0, ratio)) if count else 0.0
                    donut_segments.append("{} {:.2f}% {:.2f}%".format(color, running, running + ratio))
                    running += ratio

                    legend_rows.append(
                        "<div class='o_err_type_row'>"
                        "<span class='o_err_type_dot' style='background:{color};'></span>"
                        "<span class='o_err_type_name' title='{label}'>{label}</span>"
                        "<span class='o_err_type_count'>{count}</span>"
                        "<span class='o_err_type_ratio'>{ratio}%</span>"
                        "</div>"
                        "<div class='o_err_type_bar_wrap'>"
                        "<span class='o_err_type_bar' style='width:{bar_width}%;background:{color};'></span>"
                        "</div>".format(
                            color=color,
                            label=escape(str(label)),
                            count=count,
                            ratio=round(ratio, 1),
                            bar_width=round(bar_width, 2),
                        )
                    )

                top_exception = top_rows[0].get("error_type") or "Unknown"
                top_exception_count = int(top_rows[0].get("id_count", 0) or 0)
                donut_chart = (
                    "<div class='o_err_donut'>"
                    "<span class='o_err_donut_ring' style='background:conic-gradient({segments});'></span>"
                    "<span class='o_err_donut_center'>"
                    "<span class='o_err_donut_total'>{total}</span>"
                    "<span class='o_err_donut_label'>TOTAL</span>"
                    "</span>"
                    "</div>"
                ).format(segments=", ".join(donut_segments), total=total_type_count)

                record.most_frequent_errors_html = (
                    "<div class='o_err_distribution_wrap'>"
                    "<div class='o_err_distribution_donut_col'>{donut}</div>"
                    "<div class='o_err_distribution_rows'>"
                    "<div class='o_err_distribution_meta'>"
                    "<span class='o_err_distribution_meta_label'>TOP EXCEPTION</span>"
                    "<span class='o_err_distribution_meta_total'>TOTAL: {total}</span>"
                    "</div>"
                    "<div class='o_err_distribution_top_exception' title='{top_exception}'>{top_exception} ({top_exception_count})</div>"
                    "{legend}"
                    "</div></div>"
                ).format(
                    donut=donut_chart,
                    total=total_type_count,
                    top_exception=escape(str(top_exception)),
                    top_exception_count=top_exception_count,
                    legend="".join(legend_rows),
                )
            else:
                record.most_frequent_errors_html = (
                    "<div style='border:1px dashed #cfd8e3;border-radius:10px;padding:18px;text-align:center;color:#6b7280;background:#fafcff;'>"
                    "No exception distribution data in this date window."
                    "</div>"
                )

            unresolved_domain = domain + [("resolved", "=", False), ("ignored", "=", False)]
            unresolved_logs = self.env["system.error.log"].search(unresolved_domain, order="create_date asc", limit=5000)
            recurring_unresolved = self.env["system.error.log"].search_count(
                unresolved_domain + [("occurrence_count", ">", 1)]
            )
            resolution_rate = (len(resolved_logs) / float(record.total_errors) * 100.0) if record.total_errors else 0.0
            critical_share = (record.critical_errors / float(record.total_errors) * 100.0) if record.total_errors else 0.0

            if unresolved_logs and unresolved_logs[0].create_date:
                oldest_delta = fields.Datetime.now() - unresolved_logs[0].create_date
                oldest_hours = max(0.0, oldest_delta.total_seconds() / 3600.0)
                if oldest_hours >= 24:
                    oldest_unresolved = "{:.1f} d".format(oldest_hours / 24.0)
                else:
                    oldest_unresolved = "{:.1f} h".format(oldest_hours)
            else:
                oldest_unresolved = "N/A"

            alert_ready = "Configured" if self.env["system.error.log"]._get_alert_recipients() else "Not configured"

            record.trend_chart_html = (
                "<div style='display:grid;grid-template-columns:repeat(2,minmax(220px,1fr));gap:10px;'>"
                "<div style='border:1px solid #dbe2ea;border-radius:10px;padding:10px;background:#fff;'>"
                "<div style='font-size:12px;color:#64748b;font-weight:600;'>Resolution Rate</div>"
                "<div style='font-size:21px;color:#1f2937;font-weight:800;line-height:1.2;'>{resolution_rate}%</div>"
                "<div style='margin-top:8px;height:8px;background:#eef2f8;border-radius:999px;overflow:hidden;'>"
                "<span style='display:block;height:8px;width:{resolution_rate}%;background:#2e7d32;border-radius:999px;'></span></div></div>"

                "<div style='border:1px solid #dbe2ea;border-radius:10px;padding:10px;background:#fff;'>"
                "<div style='font-size:12px;color:#64748b;font-weight:600;'>Oldest Unresolved Age</div>"
                "<div style='font-size:21px;color:#9b1c1c;font-weight:800;line-height:1.2;'>{oldest_unresolved}</div>"
                "<div style='font-size:12px;color:#6b7280;margin-top:2px;'>Focus this first to reduce backlog risk.</div></div>"

                "<div style='border:1px solid #dbe2ea;border-radius:10px;padding:10px;background:#fff;'>"
                "<div style='font-size:12px;color:#64748b;font-weight:600;'>Recurring Unresolved Errors</div>"
                "<div style='font-size:21px;color:#1f2937;font-weight:800;line-height:1.2;'>{recurring_unresolved}</div>"
                "<div style='font-size:12px;color:#6b7280;margin-top:2px;'>Grouped by fingerprint / repeat occurrences.</div></div>"

                "<div style='border:1px solid #dbe2ea;border-radius:10px;padding:10px;background:#fff;'>"
                "<div style='font-size:12px;color:#64748b;font-weight:600;'>Critical Share & Alert Status</div>"
                "<div style='font-size:21px;color:#b06a00;font-weight:800;line-height:1.2;'>{critical_share}%</div>"
                "<div style='font-size:12px;color:#6b7280;margin-top:2px;'>Alert recipients: <strong>{alert_ready}</strong></div></div>"
                "</div>"
            ).format(
                resolution_rate=round(max(0.0, min(100.0, resolution_rate)), 1),
                oldest_unresolved=oldest_unresolved,
                recurring_unresolved=recurring_unresolved,
                critical_share=round(max(0.0, min(100.0, critical_share)), 1),
                alert_ready=alert_ready,
            )

    @api.depends("date_from", "date_to")
    def _compute_recent_errors(self):
        for record in self:
            domain = record._date_domain()
            record.recent_error_ids = self.env["system.error.log"].search(
                domain + [("resolved", "=", False), ("ignored", "=", False)],
                limit=15,
            )

    @api.constrains("date_from", "date_to")
    def _check_dates(self):
        for record in self:
            if record.date_from and record.date_to and record.date_from > record.date_to:
                raise ValidationError(_("From date must be before or equal to To date."))

    def _date_domain(self):
        self.ensure_one()
        start = fields.Datetime.to_datetime(self.date_from)
        end = fields.Datetime.to_datetime(self.date_to) + timedelta(days=1)
        return [("create_date", ">=", start), ("create_date", "<", end)]

    def _open_logs(self, extra_domain=None):
        self.ensure_one()
        action = self.env.ref("system_error_logger.action_system_error_log").read()[0]
        domain = self._date_domain()
        if extra_domain:
            domain.extend(extra_domain)
        action["domain"] = domain
        return action

    def action_open_all(self):
        return self._open_logs()

    def action_open_unresolved(self):
        return self._open_logs(extra_domain=[("resolved", "=", False), ("ignored", "=", False)])

    def action_open_critical(self):
        return self._open_logs(extra_domain=[("is_critical", "=", True)])

    def action_open_last_24h(self):
        return self._open_logs(extra_domain=[("create_date", ">=", fields.Datetime.now() - timedelta(hours=24))])

    def action_resolve_stale_errors(self):
        self.ensure_one()
        cutoff = fields.Datetime.now() - timedelta(days=7)
        stale = self.env["system.error.log"].search(
            [
                ("resolved", "=", False),
                ("ignored", "=", False),
                ("create_date", "<", cutoff),
            ]
        )
        count = len(stale)
        if stale:
            stale.action_mark_resolved()
        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": _("Stale Errors Resolved"),
                "message": _("Resolved %s stale unresolved errors older than 7 days.") % count,
                "type": "success",
                "sticky": False,
                "next": {"type": "ir.actions.client", "tag": "reload"},
            },
        }

    def action_refresh(self):
        return {"type": "ir.actions.client", "tag": "reload"}

    def action_generate_test_error(self):
        self.ensure_one()
        try:
            raise RuntimeError("Manual test error from System Error Dashboard")
        except RuntimeError as exception:
            self.env["system.error.log"].sudo().create_from_exception(exception, request=None, env=self.env)
        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": _("Test Error Logged"),
                "message": _("A test error record has been created successfully."),
                "type": "success",
                "sticky": False,
                "next": {"type": "ir.actions.client", "tag": "reload"},
            },
        }
