# shaman.shaman

import datetime
import json
import logging
import logging.handlers
import os
import subprocess

from ..crypto import keys, secp384r1, x509
from ..acme   import Client, Error, ServerError

formatter = logging.Formatter('%(levelname)s %(message)s')

outHandler = logging.StreamHandler()
outHandler.setFormatter(formatter)
logging.getLogger().addHandler(outHandler)

logger = logging.getLogger(__name__)

class Shaman:
    def __init__(self):
        self._filename = 'shaman.json'
        with open(self._filename) as f:
            self._config = json.load(f)
        logging.getLogger().setLevel(self._config.get('logThreshold', 20))

    def _log(self, message, level=logging.INFO):
        logger.log(level, message)

    def _write_config(self):
        with open(self._filename, 'w') as f:
            json.dump(self._config, f, indent=4, sort_keys=True)

    def _get_or_make_key(self, config, name):
        if 'key' in config:
            with open(config['key'], 'rb') as f:
                key = keys.from_file(f)
        else:
            key = secp384r1.make_key()

            path = name + '.key.priv.pem'
            with open(path, 'wb', opener=keys.opener) as f:
                keys.to_file(key, f)
            config['key'] = path
            self._write_config()
        return key

    def _make_client(self):
        acct_key = self._get_or_make_key(self._config, 'account')
        self._client = Client(self._config['server'], acct_key)

    def _add_account(self):
        acct_id, _ = self._client.new_account()
        self._config['account_id'] = acct_id
        self._write_config()
        self._log(f'created account {acct_id}')

        return acct_id

    def _check_or_add_account(self):
        if 'account_id' in self._config:
            acct_id = self._config['account_id']
        else:
            acct_id = self._add_account()
        self._client.set_account_id(acct_id)

    def _load_domain_csr(self, name, domain):
        path = domain['csr']
        with open(path, 'rb') as f:
            try:
                csr, names = x509.load_csr(f.read())
            except ValueError as e:
                raise Error(f'invalid CSR {path}: {e}')
        if names != {name}:
            raise Error(f'CSR {path} is for {", ".join(sorted(names))}, '
                        f'not {name}')
        return csr

    def _add_order(self, name, domain):
        order_id, order = self._client.new_order([{
            'type':   'dns',
            'value':  name,
        }], self._config['profile'])
        domain['order_id'] = order_id
        self._write_config()
        self._log(f'{name}: created order {order_id}')

        return order_id, order

    def _respond_challenges(self, name, challenges):
        authenticators = self._config.get('authenticators', {})
        for challenge in challenges:
            if challenge['status'] != 'pending':
                continue

            chal_type = challenge['type']
            authenticator = authenticators.get(chal_type, None)
            if authenticator == None:
                continue

            url = challenge['url']
            token, key_auth = self._client.authorize_challenge(url)
            auth = subprocess.Popen([authenticator, name],
                                     stdin=subprocess.PIPE,
                                     stdout=subprocess.DEVNULL)
            auth.communicate(input=token + b'\n' + key_auth + b'\n')
            if auth.returncode:
                raise RuntimeError(f'Failed to run {chal_type}')
            self._log(f'{name}: authenticated with {chal_type}')

            self._client.validate_challenge(url)
            self._log(f'{name}: validating challenge')

            break
        else:
            types = ' or '.join(c['type'] for c in challenges)
            raise RuntimeError('Failed to find authenticator for ' + name +
                               ' needed: ' + types)

    def _update_cert(self, name, path, certificate):
        needs_write = True
        if os.path.exists(path):
            with open(path, 'rb') as f:
                existing_cert = f.read()
            if certificate == existing_cert:
                needs_write = False

        if needs_write:
            self._log(f'{name}: updating {path}')
            with open(path, 'wb') as f:
                f.write(certificate)

    def _update_landmark_cert(self, name, alternates):
        # the landmark-relative certificate is optional and only available
        # some time after issuance, so failing to get it is not an error
        if not alternates:
            return

        try:
            certificate, _ = self._client.get_certificate(alternates[0])
        except Error as e:
            self._log(f'{name}: failed to get landmark certificate: '
                      f'{e.args[0]}', logging.WARNING)
            return

        if certificate == None:
            self._log(f'{name}: landmark certificate is not yet available')
            return

        self._update_cert(name,
                          name + '.landmark.cert.pub.pem',
                          certificate.encode('ascii'))

    def _check_order(self, name, domain, key, csr):
        order_id = domain['order_id']
        try:
            order = self._client.get(order_id)
            if order['status'] == 'invalid':
                self._log(f'{name}: order {order_id} was invalid')
                order = None
        except ServerError as e:
            if e.status_code == 404:
                self._log(f'{name}: order {order_id} was not found')
                order = None
            else:
                raise e

        if order == None:
            del domain['order_id']
            self._write_config()
            order_id, order = self._add_order(name, domain)

        if order['status'] == 'pending':
            for authz_id in order['authorizations']:
                authz = self._client.get(authz_id)

                # TBD: handle other 'authz' states?
                if authz['status'] == 'pending':
                    self._log(f'{name}: authorizing {authz_id}')
                    self._respond_challenges(name, authz['challenges'])
                    # poll for the order status next time
                    # TBD: should we poll immediately?
                    return
        elif order['status'] == 'ready':
            self._log(f'{name}: finalizing order')
            if csr == None:
                self._client.finalize_order(order_id, key, [name])
            else:
                self._client.finalize_order_with_csr(order_id, csr)
        elif order['status'] == 'valid':
            certificate_id = order['certificate']
            self._log(f'{name}: got certificate {certificate_id}')
            domain['certificate_id'] = certificate_id
            del domain['order_id']
            self._write_config()

            certificate = self._client.get_order_certificate(order_id)
            certificate = certificate.encode('ascii')

            self._update_cert(name, name + '.cert.pub.pem', certificate)

    def _is_cert_valid(self, name, domain, cert):
        fraction = self._config.get('renewAtAgeFraction', 0.667)
        if not 0 < fraction < 1:
            raise Error(f'renewAtAgeFraction must be between 0 and 1, not '
                        f'{fraction}')

        not_before, not_after = x509.get_validity(cert)
        now = datetime.datetime.now(datetime.timezone.utc)
        if now - not_before >= fraction * (not_after - not_before):
            self._log(f'{name}: cert will expire in {not_after - now}')
            return False
        return True

    def _check_domain(self, name, domain):
        if 'csr' in domain:
            key = None
            csr = self._load_domain_csr(name, domain)
        else:
            key = self._get_or_make_key(domain, name)
            csr = None

        if 'order_id' in domain:
            self._check_order(name, domain, key, csr)
        elif 'certificate_id' in domain:
            certificate_id = domain['certificate_id']
            certificate, alternates = self._client.get_certificate(
                                                                certificate_id)
            if certificate == None:
                raise Error(f'certificate {certificate_id} is not yet '
                            f'available')
            certificate = certificate.encode('ascii')

            if self._is_cert_valid(name, domain, certificate):
                self._update_cert(name, name + '.cert.pub.pem', certificate)
                self._update_landmark_cert(name, alternates)
            else:
                del domain['certificate_id']
                self._write_config()

                if 'order_id' not in domain:
                    self._check_domain(name, domain)
        else:
            self._add_order(name, domain)
            # TBD: should we check domain again?

    def _check_domains(self):
        for name, domain in self._config['domains'].items():
            try:
                self._check_domain(name, domain)
            except Error as e:
                self._log(f'{name}: {e.args[0]}', logging.ERROR)
            except IOError as e:
                self._log(f'{name}: {e}', logging.ERROR)

    def run(self):
        try:
            self._make_client()
            # checked on every run, not just when ordering, so that a missing
            # or withdrawn profile is reported before any renewal is due
            self._client.check_profile(self._config.get('profile'))
            self._check_or_add_account()
            self._check_domains()
        except Error as e:
            self._log(f'{e.args[0]}', logging.ERROR)

