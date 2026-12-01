"""
WebRecon exception types.

NetworkError also derives from requests' RequestException so that code written
against plain ``requests`` (``except requests.RequestException``) keeps working
when a call goes through RateLimitedSession.
"""

import requests


class WebReconException(Exception):
    """Base exception for WebRecon errors."""


class ToolNotFound(WebReconException):
    """Tool is not installed or not in PATH."""


class NetworkError(WebReconException, requests.exceptions.RequestException):
    """Network-related error (connection, timeout, DNS)."""


class ParseError(WebReconException):
    """Error parsing response or data."""


class ConfigError(WebReconException):
    """Configuration error."""
