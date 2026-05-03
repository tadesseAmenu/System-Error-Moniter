{
    'name': 'System Error Logger',
    'version': '17.0.1.0.1',
    'category': 'Technical',
    'summary': 'Track Odoo errors, display dashboard, and alert admins',
    'images': ['static/description/icon.png'],
    'author': 'Your Name',
    'license': 'LGPL-3',
    'depends': ['base', 'mail', 'web'],
    'data': [
        'security/error_logger_security.xml',
        'security/ir.model.access.csv',
        'data/error_logger_config.xml',
        'data/email_template.xml',
        'data/alert_cron.xml',
        'views/error_log_views.xml',
        'views/dashboard_views.xml',
        'views/settings_views.xml',
        'views/menu_views.xml'
    ],
    'assets': {
        'web.assets_backend': [
            'system_error_logger/static/src/scss/system_error_monitor.scss',
        ],
    },
    'installable': True,
    'application': True,
}
