from odoo.tests.common import TransactionCase


class TestSystemErrorLogger(TransactionCase):
    def test_create_from_exception(self):
        try:
            raise ValueError("Sample logger test error")
        except Exception as exception:
            record = self.env["system.error.log"].create_from_exception(exception, request=None, env=self.env)

        self.assertTrue(record)
        self.assertEqual(record.error_type, "ValueError")
        self.assertIn("Sample logger test error", record.name)

    def test_resolution_actions(self):
        record = self.env["system.error.log"].create(
            {
                "name": "Manual test log",
                "error_type": "RuntimeError",
                "traceback": "test traceback",
            }
        )
        record.action_mark_resolved()
        self.assertTrue(record.resolved)
        self.assertTrue(record.resolved_date)

        record.action_mark_unresolved()
        self.assertFalse(record.resolved)

        record.action_mark_ignored()
        self.assertTrue(record.ignored)

    def test_send_alert_emails_no_crash(self):
        self.env["system.error.log"].create(
            {
                "name": "Alert candidate",
                "error_type": "RuntimeError",
                "traceback": "test traceback",
                "is_critical": True,
            }
        )
        # Should execute safely even when no outbound mail server is configured.
        self.env["system.error.log"].send_alert_emails()

    def test_settings_persist_to_config(self):
        settings = self.env["system.error.logger.settings"].create(
            {
                "alert_emails": "admin@example.com,dev@example.com",
                "alert_threshold": 4,
                "alert_critical_only": True,
                "alert_error_types": "KeyError,RuntimeError",
                "log_request_params": False,
                "retention_days": 60,
            }
        )
        settings.action_save()

        params = self.env["ir.config_parameter"].sudo()
        self.assertEqual(params.get_param("system_error_logger.alert_emails"), "admin@example.com,dev@example.com")
        self.assertEqual(params.get_param("system_error_logger.alert_threshold"), "4")
        self.assertEqual(params.get_param("system_error_logger.alert_critical_only"), "True")
        self.assertEqual(params.get_param("system_error_logger.alert_error_types"), "KeyError,RuntimeError")
        self.assertEqual(params.get_param("system_error_logger.log_request_params"), "False")
        self.assertEqual(params.get_param("system_error_logger.retention_days"), "60")

    def test_dashboard_actions(self):
        dashboard = self.env["system.error.dashboard"].create({})

        notif = dashboard.action_generate_test_error()
        self.assertEqual(notif.get("tag"), "display_notification")

        notif_resolve = dashboard.action_resolve_stale_errors()
        self.assertEqual(notif_resolve.get("tag"), "display_notification")

        action = dashboard.action_open_unresolved()
        self.assertEqual(action.get("res_model"), "system.error.log")
