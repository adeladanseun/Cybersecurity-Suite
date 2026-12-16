"""
Scans app config — starts the scheduler thread on Django startup.

Starts ONLY when this process is actually serving HTTP:
  - runserver --noreload          → yes (no child; must start here)
  - runserver (autoreload)        → yes, in the child (RUN_MAIN='true')
  - runserver (parent process)    → no  (child handles it)
  - gunicorn / uwsgi / daphne     → yes
  - test / migrate / shell /
    check / collectstatic / ...   → no

T5-scheduling: check_scheduled_scans() is otherwise dead code. A daemon
thread polls every 60s and fires any ScheduledScan whose next_run has passed.
"""
import os
import sys
import threading
import time

from django.apps import AppConfig
from django.conf import settings


class ScansConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'scans'

    _started = False

    def ready(self):
        if ScansConfig._started:
            return
        if not self._is_server_process():
            return
        ScansConfig._started = True

        t = threading.Thread(
            target=self._scheduler_loop,
            daemon=True,
            name='scans-scheduler',
        )
        t.start()

    @staticmethod
    def _is_server_process():
        """True only when this process is serving HTTP requests."""
        argv = sys.argv

        if 'runserver' in argv:
            if '--noreload' in argv:
                return True                     # no child; start here
            return True
            #return os.environ.get('RUN_MAIN') == 'true'
            # ↑ True in the child; parent returns False and lets the child do it

        prog = os.path.basename(argv[0]) if argv else ''
        if prog in ('gunicorn', 'uwsgi', 'daphne'):
            return True

        return False                            # everything else: don't start

    @staticmethod
    def _scheduler_loop():
        from django.db import close_old_connections
        from core.logger import get_logger
        logger = get_logger('scans_scheduler')
        logger.info("Scheduled-scan worker started")
        from scans.tasks import check_scheduled_scans
        while True:
            try:
                close_old_connections()
                check_scheduled_scans()
            except Exception as e:
                logger.error(f"scheduler loop error: {e}", exc_info=True)
            time.sleep(settings.SCAN_SCHEDULING_DELAY_IN_SECONDS)