"""
Scans app config — starts the scheduler thread on Django startup.

T5-scheduling: check_scheduled_scans() is otherwise dead code. A daemon
thread polls every 60s and fires any ScheduledScan whose next_run has
passed. Thread starts once per process (guarded by _started); no Celery.
"""
import os
import sys
import threading
import time

from django.apps import AppConfig


class ScansConfig(AppConfig):
    default_auto_field = 'django.db.models.BigAutoField'
    name = 'scans'

    _started = False

    def ready(self):
        # Avoid double-start in dev under runserver's autoreloader.
        # RUN_MAIN == 'true' is set in the child process.
        if os.environ.get('RUN_MAIN') != 'true' and 'runserver' in sys.argv:
            return
        # Never start in test runs or during migrations.
        if any(a in sys.argv for a in ('test', 'migrate', 'makemigrations', 'shell')):
            return
        if ScansConfig._started:
            return
        ScansConfig._started = True

        t = threading.Thread(target=self._scheduler_loop, daemon=True, name='scans-scheduler')
        t.start()

    @staticmethod
    def _scheduler_loop():
        # Import inside the thread so models are ready
        from django.db import close_old_connections
        from core.logger import get_logger
        logger = get_logger('scans_scheduler')
        logger.info("Scheduled-scan worker started")
        while True:
            try:
                close_old_connections()
                from scans.tasks import check_scheduled_scans
                check_scheduled_scans()
            except Exception as e:
                logger.error(f"scheduler loop error: {e}", exc_info=True)
            time.sleep(60)