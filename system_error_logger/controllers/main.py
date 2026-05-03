from odoo import http


class SystemErrorLoggerController(http.Controller):
    @http.route("/system_error_logger/test_error", type="http", auth="user")
    def test_error(self):
        """Debug endpoint to verify error capture and alert flow."""
        raise RuntimeError("Intentional test error from system_error_logger")
