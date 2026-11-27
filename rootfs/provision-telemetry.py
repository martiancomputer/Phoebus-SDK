#!/usr/bin/env python3
"""Require private external logging configuration in every firmware image."""
import argparse
import ipaddress
from pathlib import Path
import shlex
import stat


def validated(path):
    fields = {'REMOTE_LOG_HOST', 'SYSLOG_PORT', 'KERNEL_LOG_PORT',
              'NETCONSOLE_PORT', 'NETCONSOLE_IFACE', 'TELEMETRY_INTERVAL'}
    values = {}
    try:
        lines = path.read_text().splitlines()
    except OSError as error:
        raise ValueError('Missing private telemetry configuration. Create secrets/telemetry.env or set TELEMETRY_CONFIG.') from error
    for line in lines:
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        key, separator, value = line.partition('=')
        if not separator or key not in fields or key in values:
            raise ValueError('Invalid or duplicate telemetry configuration field')
        tokens = shlex.split(value, comments=True)
        if len(tokens) > 1:
            raise ValueError('Invalid telemetry configuration value')
        values[key] = tokens[0] if tokens else ''
    if set(values) != fields or not values['REMOTE_LOG_HOST']:
        raise ValueError('External logging requires a nonempty private collector address')
    address = ipaddress.IPv4Address(values['REMOTE_LOG_HOST'])
    if address.is_multicast or address.is_unspecified or int(address) == 0xffffffff:
        raise ValueError('Collector must be a unicast IPv4 address')
    ports = [int(values[key]) for key in ('SYSLOG_PORT', 'KERNEL_LOG_PORT', 'NETCONSOLE_PORT')]
    if any(port < 1024 or port > 65535 for port in ports) or len(set(ports)) != 3:
        raise ValueError('Logging ports must be distinct and in 1024..65535')
    if values['NETCONSOLE_IFACE'] not in ('', 'auto', *('eth0.' + str(i) for i in range(2, 8))):
        raise ValueError('Invalid validated netconsole interface')
    if values['TELEMETRY_INTERVAL'] not in ('5', '10', '15', '30', '60'):
        raise ValueError('Invalid telemetry interval')
    return values


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('root', type=Path, nargs='?')
    parser.add_argument('--config', type=Path)
    parser.add_argument('--validate-config', type=Path)
    parser.add_argument('--check', action='store_true')
    args = parser.parse_args()
    try:
        if args.validate_config:
            validated(args.validate_config)
            return
        if args.root is None:
            parser.error('A staged root filesystem is required')
        root = args.root
        destination = root / 'etc/phoebus-telemetry.conf'
        values = validated(destination if args.check else args.config)
        services = root / 'etc/s6/source'
        if 'logging' not in (services/'ok-all/contents').read_text().split():
            raise ValueError('Default service bundle must include external logging')
        if not {'telemetry', 'kmsg-relay'} <= set((services/'logging/contents').read_text().split()):
            raise ValueError('External kernel and telemetry services are required')
        relays = [root/'usr/libexec/kmsg-relay', root/'usr/libexec/phoebus-kmsg-relay']
        if not any(relay.is_file() and relay.stat().st_mode & 0o111 for relay in relays):
            raise ValueError('Kernel log relay executable is missing')
        if not args.check:
            destination.write_text(''.join(f'{key}={value}\n' for key, value in values.items()))
            destination.chmod(0o600)
        elif stat.S_IMODE(destination.stat().st_mode) != 0o600:
            raise ValueError('Private telemetry configuration must have mode 0600')
    except (OSError, TypeError, ValueError) as error:
        parser.exit(1, f'Telemetry image validation failed. {error}\n')
    print('PASS external logging configuration and automatic startup')


if __name__ == '__main__':
    main()
