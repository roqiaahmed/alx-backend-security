from .models import SuspiciousIP
from celery import shared_task
from django.core.cache import cache

#  can improve it by
# middlewarw: log  Every request (IP, path, timestamp) in a lightweight RequestLog
# Celery runs every hour and queries the logs:
# 1- Count requests per IP in the last hour → flag >100.
# 2- Check paths per IP in the last hour → flag sensitive.


@shared_task
def defind_suspicious_iP():
    suspicious_ip_cache = cache.get("suspiciousIp", {})

    for ip, reason in suspicious_ip_cache.items():
        SuspiciousIP.objects.get_or_create(ip_address=ip, defaults={"reason": reason})

    # Clear cache after persisting
    cache.delete("suspiciousIp")
