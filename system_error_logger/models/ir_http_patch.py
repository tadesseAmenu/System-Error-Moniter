import logging

from odoo import api, http, models

_logger = logging.getLogger(__name__)


class IrHttp(models.AbstractModel):
    _inherit = "ir.http"

    @api.model
    def _handle_exception(self, exception):
        """Log unhandled HTTP exceptions into system.error.log."""
        response = super()._handle_exception(exception)

        try:
            request = http.request
            env = request.env if request and request.env else self.env
            if env and env.registry:
                env["system.error.log"].sudo().create_from_exception(exception, request=request, env=env)
        except Exception:
            _logger.exception("System Error Logger failed while recording an exception")

        return response
