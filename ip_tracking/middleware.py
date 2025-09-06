from .models import RequestLog, BlockedIP
import logging
from django.http import HttpResponseForbidden
from django.core.cache import cache
import os
import ipinfo
from django_ratelimit.decorators import ratelimit

logger = logging.getLogger(__name__)


def getIpAddress(request):
    x_forwarded_for = request.META.get("HTTP_X_FORWARDED_FOR")
    if x_forwarded_for:
        ip_address = x_forwarded_for.split(",")[0].strip()
    else:
        ip_address = request.META.get("REMOTE_ADDR")
    return ip_address


def get_ip_details(ip_address=None):
    cache_key = f"ipinfo:{ip_address}"
    cached_data = cache.get(cache_key)
    if cached_data:
        print(f"cached_data ==========> {cached_data}")
        return cached_data
    if ip_address in ("127.0.0.1", "::1"):  # localhost IPv4 & IPv6
        return {"city": "Localhost", "country": "Local"}
    ipinfo_token = os.getenv("IPINFO_TOKEN")
    if not ipinfo_token:
        logger.warning("IPINFO_TOKEN not set, skipping IP lookup")
        return {}
    try:
        handler = ipinfo.getHandler(ipinfo_token)
        details = handler.getDetails(ip_address)
        print(f"details are {details}")
        ip_data = {
            "country": details.country,
            "city": details.city,
        }

        cache.set(cache_key, ip_data, 60 * 60 * 24)  # cache for 24 hours
        return ip_data
    except Exception as e:
        logger.error(f"Error fetching IP details for {ip_address}: {e}")
        return {}


class GetClientIpMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        ip_address = getIpAddress(request)
        path = request.path
        ip_data = get_ip_details(ip_address)
        country = ip_data.get("country")
        city = ip_data.get("city")
        RequestLog.objects.create(
            ip_address=ip_address, path=path, country=country, city=city
        )
        logger.info(f"IP: {ip_address}, Path: {path}, Country: {country}, City: {city}")

        return self.get_response(request)


class BlockedIPMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    def __call__(self, request):
        ip_address = getIpAddress(request)
        if BlockedIP.objects.filter(ip_address=ip_address).exists():
            return HttpResponseForbidden("Your IP has been blocked.")

        return self.get_response(request)


def saveIpSuspiciousCash(ip_address, reason):
    suspicious_cache = cache.get("suspiciousIp", {})
    suspicious_cache[ip_address] = reason
    cache.set("suspiciousIp", suspicious_cache, 60 * 60 * 24)


class DetectSuspiciousActivityMiddleware:
    def __init__(self, get_response):
        self.get_response = get_response

    @ratelimit(key="ip", rate="100/h")
    def __call__(self, request):
        was_limited = getattr(request, "limited", False)
        ip_address = getIpAddress(request)
        reason = ""
        if was_limited:
            reason = "Exceeding 100 requests/hour"
            saveIpSuspiciousCash(ip_address, reason)
        sensitive_paths = [
            "/admin/",
            "/login/",
            "/api/auth/",
        ]
        for path in sensitive_paths:
            if path in request.path:
                reason = "Accessing sensitive paths"
                saveIpSuspiciousCash(ip_address, reason)
        return self.get_response(request)
