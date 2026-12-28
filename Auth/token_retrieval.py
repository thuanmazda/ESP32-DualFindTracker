#
#  GoogleFindMyTools - A set of tools to interact with the Google Find My API
#  Copyright © 2024 Leon Böttger. All rights reserved.
#

import gpsoauth

from Auth.aas_token_retrieval import get_aas_token
from Auth.fcm_receiver import FcmReceiver


def request_token(username, scope, play_services = False):

    aas_token = get_aas_token()
    android_id = FcmReceiver().get_android_id()
    request_app = 'com.google.android.gms' if play_services else 'com.google.android.apps.adm'

    auth_response = gpsoauth.perform_oauth(
        username, aas_token, android_id,
        service='oauth2:https://www.googleapis.com/auth/' + scope,
        app=request_app,
        client_sig='38918a453d07199354f8b19af05ec6562ced5788')
    if 'Auth' not in auth_response:
        err = auth_response.get('Error', 'Unknown')
        detail = auth_response.get('ErrorDetail')
        keys = sorted(k for k in auth_response.keys() if k not in ('Auth', 'Token'))
        raise RuntimeError(
            f"Google OAuth failed for scope={scope}: Error={err}"
            + (f" ({detail})" if detail else "")
            + f" [fields={keys}]. Delete or refresh 'aas_token' in Auth/secrets.json and re-login via Chrome."
        )
    token = auth_response['Auth']

    return token