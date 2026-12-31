"""Security configuration and HTTP authorization helpers."""

import hmac

from flask import jsonify, request


def request_is_authorized(token, *, allow_basic=False):
    authorization = request.authorization
    if authorization is None:
        return False

    scheme = authorization.type.lower()
    if scheme == "bearer":
        supplied_token = authorization.token
    elif (
        allow_basic
        and scheme == "basic"
        and authorization.username == "gateway"
    ):
        supplied_token = authorization.password
    else:
        return False

    return (
        isinstance(supplied_token, str)
        and hmac.compare_digest(supplied_token, token)
    )


def authentication_required_response(challenge):
    response = jsonify(error="authentication required")
    response.status_code = 401
    response.headers["WWW-Authenticate"] = challenge
    return response
