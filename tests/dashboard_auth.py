"""Explicit authentication for local dashboard regression fixtures."""
import urllib.request
from src.orchestra.action_policy import operator_auth_header


def auth(server):
    return {"Authorization": operator_auth_header(server.operator_token)}


def authenticated_request(url, server, **kwargs):
    headers = {**auth(server), **kwargs.pop("headers", {})}
    return urllib.request.Request(url, headers=headers, **kwargs)
