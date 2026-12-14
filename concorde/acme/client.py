# concorde.acme.client

import json
import time

import requests
from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from ..crypto import mldsa44, secp384r1, x509
from .        import operations

class Error(Exception):
    pass

class ServerError(Error):
    def __init__(self, status_code, *args, **kwargs):
        super().__init__(*args, **kwargs)
        self.status_code = status_code

class Client:
    def __init__(self, url, key=None, account_id=None):
        self._nonce      = None
        self._key        = key
        self._account_id = account_id

        self._session = requests.Session()
        self._session.headers['content-type'] = 'application/jose+json'

        directory = self._session.get(url)
        directory.raise_for_status()
        self._directory = directory.json()

    def set_account_id(self, account_id):
        if self._account_id != None:
            raise Error(f'Account already set to {self._account_id}')
        self._account_id = account_id

    def get_account_id(self, account_id):
        if self._account_id == None:
            raise Error('Account not yet set')
        self._account_id = account_id
        return self._account_id

    def _needs_account_id(method):
        def result(self, *args, **kwargs):
            if self._account_id == None:
                raise Error('An account ID is required for this operation')
            return method(self, *args, **kwargs)
        return result

    def _get_nonce(self):
        nonce_url = self._directory['newNonce']
        nonce = self._session.head(nonce_url)
        nonce.raise_for_status()
        return nonce.headers['Replay-Nonce']

    def _sign_payload(self, url, payload):
        header = {
            'nonce': self._nonce,
            'url':   url,
        }
        if self._account_id != None:
            header['kid'] = self._account_id

        data = operations.sign(self._key, header, payload)
        return json.dumps(data).encode('ascii')

    def _post(self, resource, payload=None, num_retries=5, headers=None):
        if self._nonce == None:
            self._nonce = self._get_nonce()

        url      = self._directory.get(resource, resource)
        response = self._session.post(url,
                                      self._sign_payload(url, payload),
                                      headers=headers)

        self._nonce = response.headers.get('Replay-Nonce')

        if 400 > response.status_code:
            return response

        if response.status_code == 503 \
                and 'Retry-After' in response.headers \
                and num_retries != 0:
            retry_after = float(response.headers['Retry-After'])
            print(f'Scheduling {resource} after {retry_after}s')
            time.sleep(retry_after)
            return self._post(resource, payload, num_retries - 1, headers)

        try:
            detail = response.json()['detail']
        except:
            detail = ''
        raise ServerError(response.status_code,
                          f'{resource} ({response.status_code}) {detail}')

    @_needs_account_id
    def get(self, resource_id):
        response = self._post(resource_id)
        if response.headers['Content-Type'].startswith('application/json'):
            return response.json()
        else:
            return response.text

    def new_account(self, contacts=None):
        account = self._post('newAccount', {
            'contact':              contacts,
            'termsOfServiceAgreed': True,
        })

        if account.status_code == 200:
            raise Error('Account creation failed, account already exists with '
                        'key')

        if account.status_code == 201:
            return account.headers['Location'], account.json()

    def _get_account_with_key(self):
        account = self._post('newAccount', {
            'onlyReturnExisting': True,
        })

        return account.headers['Location'], account.json()

    @_needs_account_id
    def _get_account_with_id(self):
        account = self._post(self._account_id, {
            'onlyReturnExisting': True,
        })

        return account.json()

    def get_account(self):
        if self._account_id == None:
            return self._get_account_with_key()
        else:
            return self._account_id, self._get_account_with_id()

    @_needs_account_id
    def update_account(self, contacts=None):
        account = self._post(self._account_id, {
            'contact':            contacts,
            'onlyReturnExisting': True,
        })

        return account.json()

    def get_profiles(self):
        profiles = self._directory.get('meta', {}).get('profiles', {})
        if not profiles:
            raise Error('The server does not offer profiles')
        return profiles

    def check_profile(self, profile):
        profiles = self.get_profiles()
        if profile not in profiles:
            raise Error(f'Profile must be one of '
                        f'{", ".join(sorted(profiles))}, not {profile}')

    @_needs_account_id
    def new_order(self, identifiers, profile):
        self.check_profile(profile)
        order = self._post('newOrder', {
            'identifiers': identifiers,
            'profile':     profile,
        })

        return order.headers['Location'], order.json()

    @_needs_account_id
    def finalize_order(self, order_id, key, names):
        builder = x509.prepare_csr(names)
        if isinstance(key, ec.EllipticCurvePrivateKey):
            if not isinstance(key.curve, ec.SECP384R1):
                raise Error(f'Unsupported curve type: {key.curve.name}')
            csr = secp384r1.sign_csr(key, builder)
        elif isinstance(key, mldsa.MLDSA44PrivateKey):
            csr = mldsa44.sign_csr(key, builder)
        else:
            raise Error('Unsupported key type: ' + str(type(key)))
        return self.finalize_order_with_csr(order_id, x509.to_bytes(csr))

    @_needs_account_id
    def finalize_order_with_csr(self, order_id, csr):
        order = self._post(self._post(order_id).json()['finalize'], {
            'csr': operations.urlsafe_b64(csr).decode('ascii'),
        })

        return order.json()

    @_needs_account_id
    def get_certificate(self, certificate_id):
        # return the certificate chain, or 'None' if it is not available yet,
        # and the URLs of any optional alternate chains
        response = self._post(certificate_id, headers={
            'Accept': 'application/pem-certificate-chain-with-properties, '
                      'application/pem-certificate-chain;q=0.9',
        })
        links = requests.utils.parse_header_links(
                                            response.headers.get('Link', ''))
        alternates = [link['url'] for link in links
                      if link.get('rel') == 'acme-optional-alternate']
        if response.status_code == 202:
            return None, alternates
        return response.text, alternates

    @_needs_account_id
    def get_order_certificate(self, order_id):
        certificate_id = self._post(order_id).json()['certificate']
        certificate, _ = self.get_certificate(certificate_id)
        if certificate == None:
            raise Error(f'Certificate {certificate_id} is not yet available')
        return certificate

    @_needs_account_id
    def authorize_challenge(self, challenge_id):
        token    = self._post(challenge_id).json()['token'].encode('ascii')
        key_auth = token + b'.' + operations.thumbprint(self._key.public_key())
        return token, key_auth

    @_needs_account_id
    def validate_challenge(self, challenge_id):
        challenge = self._post(challenge_id, {})
        return challenge.json()

