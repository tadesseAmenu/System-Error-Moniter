from odoo import _, api, fields, models
from odoo.exceptions import ValidationError


class SystemErrorLoggerSettings(models.TransientModel):
    _name = "system.error.logger.settings"
    _description = "System Error Logger Settings"

    alert_emails = fields.Char(string="Alert Recipients", help="Comma separated email addresses")
    alert_threshold = fields.Integer(string="Alert Threshold (per hour)", default=3)
    alert_critical_only = fields.Boolean(
        string="Alert Critical Errors Only",
        compute="_compute_alert_critical_only",
        inverse="_inverse_alert_critical_only",
        readonly=False,
    )
    alert_error_types = fields.Char(string="Alert Exception Types", help="Comma separated types, e.g. KeyError,ValueError")
    log_request_params = fields.Boolean(string="Log Request Parameters", default=True)
    retention_days = fields.Integer(string="Retention Days", default=180)

    @api.constrains("alert_threshold", "retention_days")
    def _check_positive_values(self):
        for record in self:
            if record.alert_threshold < 1:
                raise ValidationError(_("Alert threshold must be at least 1."))
            if record.retention_days < 1:
                raise ValidationError(_("Retention days must be at least 1."))

    @api.constrains("alert_emails")
    def _check_alert_emails(self):
        for record in self:
            if not record.alert_emails:
                continue
            emails = [email.strip() for email in record.alert_emails.replace(";", ",").split(",") if email.strip()]
            for email in emails:
                if "@" not in email or email.startswith("@") or email.endswith("@"):
                    raise ValidationError(_("Invalid email: %s") % email)

    def _param(self):
        return self.env["ir.config_parameter"].sudo()

    def _compute_alert_critical_only(self):
        value = self._param().get_param("system_error_logger.alert_critical_only", "False") == "True"
        for record in self:
            record.alert_critical_only = value

    def _inverse_alert_critical_only(self):
        params = self._param()
        for record in self:
            params.set_param("system_error_logger.alert_critical_only", "True" if record.alert_critical_only else "False")

    def default_get(self, fields_list):
        values = super().default_get(fields_list)
        params = self._param()
        values.update(
            {
                "alert_emails": params.get_param("system_error_logger.alert_emails", ""),
                "alert_threshold": int(params.get_param("system_error_logger.alert_threshold", "3")),
                "alert_error_types": params.get_param("system_error_logger.alert_error_types", ""),
                "log_request_params": params.get_param("system_error_logger.log_request_params", "True") == "True",
                "retention_days": int(params.get_param("system_error_logger.retention_days", "180")),
            }
        )
        return values

    def action_save(self):
        self.ensure_one()
        params = self._param()
        params.set_param("system_error_logger.alert_emails", self.alert_emails or "")
        params.set_param("system_error_logger.alert_threshold", str(max(1, self.alert_threshold or 1)))
        params.set_param("system_error_logger.alert_critical_only", "True" if self.alert_critical_only else "False")
        params.set_param("system_error_logger.alert_error_types", self.alert_error_types or "")
        params.set_param("system_error_logger.log_request_params", "True" if self.log_request_params else "False")
        params.set_param("system_error_logger.retention_days", str(max(1, self.retention_days or 1)))
        return {
            "type": "ir.actions.client",
            "tag": "display_notification",
            "params": {
                "title": _("Saved"),
                "message": _("System Error Logger settings have been updated."),
                "type": "success",
                "sticky": False,
                "next": {"type": "ir.actions.act_window_close"},
            },
        }
