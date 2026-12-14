# shaman.shaman

import datetime
import json
import logging
import logging.handlers
import os
import subprocess

from cryptography.hazmat.primitives.asymmetric import ec, mldsa

from ..crypto import keys, mldsa44, secp384r1, x509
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

    def _path(self, name, slot, suffix):
        # each slot keeps its domains' files in a subdirectory of its name
        return os.path.join(slot, name + suffix)

    def _get_or_make_domain_key(self, name, slot):
        key_type = self._config['certificateOptions'][slot]['keyType']
        path     = self._path(name, slot, '.key.priv.pem')
        if os.path.exists(path):
            with open(path, 'rb') as f:
                key = keys.from_file(f)
        else:
            if key_type == 'ML-DSA-44':
                key = mldsa44.make_key()
            else:
                key = secp384r1.make_key()
            with open(path, 'wb', opener=keys.opener) as f:
                keys.to_file(key, f)

        if key_type == 'ML-DSA-44':
            is_key_type = isinstance(key, mldsa.MLDSA44PrivateKey)
        else:
            is_key_type = isinstance(key, ec.EllipticCurvePrivateKey) \
                    and isinstance(key.curve, ec.SECP384R1)
        if not is_key_type:
            raise Error(f'key {path} is not of type {key_type}')
        return key

    def _make_client(self):
        acct_key = self._get_or_make_key(self._config, 'account')
        self._client = Client(self._config['server'], acct_key)

    def _check_certificate_options(self):
        # checked on every run, not just when ordering, so that a missing
        # or withdrawn profile is reported before any renewal is due
        slots = self._config.get('certificateOptions')
        if not slots:
            raise Error('certificateOptions is required')
        for slot, options in slots.items():
            if slot in ('', '.', '..') or '/' in slot:
                raise Error(f"'{slot}' is not a valid certificateOptions "
                            f"name, as it is used as a directory name")
            try:
                self._client.check_profile(options.get('profile'))
            except Error as e:
                raise Error(f'{slot}: {e.args[0]}')
            if options.get('keyType') not in ('P-384', 'ML-DSA-44'):
                raise Error(f'{slot}: keyType must be P-384 or ML-DSA-44, '
                            f'not {options.get("keyType")}')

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

    def _load_domain_csr(self, name, path):
        with open(path, 'rb') as f:
            try:
                csr, names = x509.load_csr(f.read())
            except ValueError as e:
                raise Error(f'invalid CSR {path}: {e}')
        if names != {name}:
            raise Error(f'CSR {path} is for {", ".join(sorted(names))}, '
                        f'not {name}')
        return csr

    def _add_order(self, name, slot, state):
        order_id, order = self._client.new_order([{
            'type':   'dns',
            'value':  name,
        }], self._config['certificateOptions'][slot]['profile'])
        state['order_id'] = order_id
        self._write_config()
        self._log(f'{slot}/{name}: created order {order_id}')

        return order_id, order

    def _respond_challenges(self, name, slot, challenges):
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
            self._log(f'{slot}/{name}: authenticated with {chal_type}')

            self._client.validate_challenge(url)
            self._log(f'{slot}/{name}: validating challenge')

            break
        else:
            types = ' or '.join(c['type'] for c in challenges)
            raise RuntimeError('Failed to find authenticator for ' + name +
                               ' needed: ' + types)

    def _update_cert(self, path, certificate):
        needs_write = True
        if os.path.exists(path):
            with open(path, 'rb') as f:
                existing_cert = f.read()
            if certificate == existing_cert:
                needs_write = False

        if needs_write:
            self._log(f'updating {path}')
            with open(path, 'wb') as f:
                f.write(certificate)

    def _update_landmark_cert(self, name, slot, alternates):
        # the landmark-relative certificate is optional and only available
        # some time after issuance, so failing to get it is not an error
        if not alternates:
            return

        try:
            certificate, _ = self._client.get_certificate(alternates[0])
        except Error as e:
            self._log(f'{slot}/{name}: failed to get landmark certificate: '
                      f'{e.args[0]}', logging.WARNING)
            return

        if certificate == None:
            self._log(f'{slot}/{name}: landmark certificate is not yet '
                      f'available')
            return

        self._update_cert(self._path(name, slot, '.landmark.cert.pub.pem'),
                          certificate.encode('ascii'))

    def _check_order(self, name, slot, state, key, csr):
        order_id = state['order_id']
        try:
            order = self._client.get(order_id)
            if order['status'] == 'invalid':
                self._log(f'{slot}/{name}: order {order_id} was invalid')
                order = None
        except ServerError as e:
            if e.status_code == 404:
                self._log(f'{slot}/{name}: order {order_id} was not found')
                order = None
            else:
                raise e

        if order == None:
            del state['order_id']
            self._write_config()
            order_id, order = self._add_order(name, slot, state)

        if order['status'] == 'pending':
            for authz_id in order['authorizations']:
                authz = self._client.get(authz_id)

                # TBD: handle other 'authz' states?
                if authz['status'] == 'pending':
                    self._log(f'{slot}/{name}: authorizing {authz_id}')
                    self._respond_challenges(name, slot, authz['challenges'])
                    # poll for the order status next time
                    # TBD: should we poll immediately?
                    return
        elif order['status'] == 'ready':
            self._log(f'{slot}/{name}: finalizing order')
            if csr == None:
                self._client.finalize_order(order_id, key, [name])
            else:
                self._client.finalize_order_with_csr(order_id, csr)
        elif order['status'] == 'valid':
            certificate_id = order['certificate']
            self._log(f'{slot}/{name}: got certificate {certificate_id}')
            state['certificate_id'] = certificate_id
            del state['order_id']
            self._write_config()

            certificate = self._client.get_order_certificate(order_id)
            certificate = certificate.encode('ascii')

            self._update_cert(self._path(name, slot, '.cert.pub.pem'),
                              certificate)

    def _is_cert_valid(self, name, slot, cert):
        fraction = self._config.get('renewAtAgeFraction', 0.667)
        if not 0 < fraction < 1:
            raise Error(f'renewAtAgeFraction must be between 0 and 1, not '
                        f'{fraction}')

        not_before, not_after = x509.get_validity(cert)
        now = datetime.datetime.now(datetime.timezone.utc)
        if now - not_before >= fraction * (not_after - not_before):
            self._log(f'{slot}/{name}: cert will expire in '
                      f'{not_after - now}')
            return False
        return True

    def _check_slot(self, name, slot, state):
        os.makedirs(slot, exist_ok=True)
        csr_path = self._path(name, slot, '.csr.pem')
        if os.path.exists(csr_path):
            key = None
            csr = self._load_domain_csr(name, csr_path)
        else:
            key = self._get_or_make_domain_key(name, slot)
            csr = None

        if 'order_id' in state:
            self._check_order(name, slot, state, key, csr)
        elif 'certificate_id' in state:
            certificate_id = state['certificate_id']
            certificate, alternates = self._client.get_certificate(
                                                                certificate_id)
            if certificate == None:
                raise Error(f'certificate {certificate_id} is not yet '
                            f'available')
            certificate = certificate.encode('ascii')

            if self._is_cert_valid(name, slot, certificate):
                self._update_cert(self._path(name, slot, '.cert.pub.pem'),
                                  certificate)
                self._update_landmark_cert(name, slot, alternates)
            else:
                del state['certificate_id']
                self._write_config()

                if 'order_id' not in state:
                    self._check_slot(name, slot, state)
        else:
            self._add_order(name, slot, state)
            # TBD: should we check domain again?

    def _check_domains(self):
        for name, domain in self._config['domains'].items():
            # a domain's entry holds only the state of each of its slots, so
            # any other value is reported rather than silently ignored
            old = sorted(field for field, value in domain.items()
                         if not isinstance(value, dict))
            if old:
                self._log(f'{name}: {", ".join(old)} must be removed, as '
                          f'keys, CSRs and certificate state belong to '
                          f'certificateOptions slots', logging.ERROR)
                continue

            for slot in self._config['certificateOptions']:
                try:
                    self._check_slot(name, slot, domain.setdefault(slot, {}))
                except Error as e:
                    self._log(f'{slot}/{name}: {e.args[0]}', logging.ERROR)
                except IOError as e:
                    self._log(f'{slot}/{name}: {e}', logging.ERROR)

    def run(self):
        try:
            self._make_client()
            self._check_certificate_options()
            self._check_or_add_account()
            self._check_domains()
        except Error as e:
            self._log(f'{e.args[0]}', logging.ERROR)

