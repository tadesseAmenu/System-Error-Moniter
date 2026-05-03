from odoo import models


class IrCron(models.Model):
    _inherit = "ir.cron"

    def _callback(self, *args, **kwargs):
        try:
            return super()._callback(*args, **kwargs)
        except Exception as exception:
            self.env["system.error.log"].sudo().create_from_exception(exception, request=None, env=self.env)
            raise
