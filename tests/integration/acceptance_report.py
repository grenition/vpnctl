"""Collect bounded acceptance evidence from the explicitly selected lab state."""
import argparse
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re

from vpnctl import __version__
from vpnctl.diagnostics import URL, UUID, secret_values
from vpnctl.state import atomic_json, read_private_json


# Only the scalar measurements named here enter the shareable report.
CHECKS = {
    'access-enforcement': 'issued_uuid_verified unknown_uuid_rejected service_uuid_rejected_at_entry credential_active_on_all_scoped_entries',
    'activation': 'initial_activation invalid_config_preserved_active failed_path_rolled_back repeat_pid_preserved health_via_vless',
    'apply': 'first.success repeat.success pids_preserved secrets_preserved',
    'closed-exit': 'empty_exit_group_blocked stopped_exit_blocked local_route_preserved direct_test_destination_available',
    'controller-offline': 'russian_direct foreign_via_cascade management_tcp_blocked_before_and_after_requests registry_unchanged !long_running_cli_required',
    'diagnostics': 'healthy.success live_geodata.success !unavailable_origin.success !unavailable_ssh.success registry_unchanged',
    'dns': 'russian_direct foreign_via_exit same_group_fallback no_cross_group_fallback unknown_no_upstream tcp_and_udp cname unsupported_type_rejected',
    'dns-lifecycle': 'bootstrap_without_system_dns tls_hostname_verified ttl_refreshed_under_load expired_not_served cname_ttl_respected policy_change_invalidated_cache',
    'entry-failover': 'foreign_dns_and_cascade !client_restarted !profile_reimported',
    'exit-admission': 'new_exit_rejected dependent_entry_unchanged previous_path_verified existing_secrets_preserved',
    'exit-failover': 'all_exits_closed foreign_dns_after_failover russian_route_preserved',
    'geodata-divergence': 'exit-1.candidate_source_available !exit-2.candidate_source_available !exit-1.server_routes.181 exit-1.server_routes.182 exit-2.server_routes.181 !exit-2.server_routes.182 !exit-1.cached_v1_client_routes.182 exit-2.cached_v1_client_routes.181',
    'geodata-hold': 'apply_kept_newer_files rollback_restored_saved_bundle ordinary_apply_preserved_hold timer_respected_hold updates_advanced_after_resume',
    'geodata-transaction': 'conflicting_candidate_rejected failed_start_restored_both_files locked_apply_preserved_pair_and_pid restored_path_verified timer_and_apply_share_lock',
    'geodata-update': 'autonomous_systemd_timer both_files_promoted unchanged_pid_preserved unavailable_source_preserved_pair health_via_vless',
    'happ-browser-dns': 'complete chrome_off.russian_dns_direct chrome_off.foreign_dns_via_exit chrome_off.unknown_dns_refused !chrome_strict_doh.managed_dns_fallback_observed',
    'happ-connection': 'success',
    'happ-import': 'core_start_success routing_verified single_subscription_import dns_verified russian_from_controller foreign_via_exit',
    'happ-provider': 'same_subscription_url provider_a.both_hashes_match provider_a.system_http_verified failed_provider_b.old_hash_matches.geosite failed_provider_b.old_hash_matches.geoip',
    'ip-boundary': 'ordinary_domain russian_priority aaaa_blocked cache_change divergent_node_dns_did_not_change_destination entry_pins_domain_requests',
    'ipv6': 'aaaa_refused baseline_reachable client_ipv6_blocked entry_ipv6_blocked',
    'managed-stop': 'timer_disabled services_stopped fixture_preserved registry_preserved',
    'policy': 'admin_blocked local_route metadata_blocked unknown_blocked',
    'profile-export': 'body_is_json diagnostic_uri_separate foreign_path_verified repeat_preserves_profile server_credential_accepted',
    'publication': 'listing_denied routing_header_present !secret_in_service_log unchanged_master_pid url_stable',
    'publication-rollback': 'credentials_preserved server_mismatch_rejected stable_url',
    'ready-nodes': 'all_role_paths_verified failed_entry_unpublished failed_exit_preserved_entries old_publication_preserved_on_failure resource_ids_preserved subscription_url_preserved uuid_preserved',
    'reconcile': 'missing_controller_ack_reconciled pids_preserved resources_preserved secrets_preserved',
    'rollback': 'missing_dependency_rejected newer_access_pending previous_path_verified publication_restored registry_preserved',
    'security-after-apply': 'two_successful_applies ssh_hardened ssh_jail_active engine_excluded_from_os_updates security_updates_active !automatic_reboot',
    'tun-dns': 'foreign_via_exit russian_direct unknown_refused_without_upstream unsupported_refused_without_upstream',
    'tunnel': 'entry_required exit_required',
    'retirement': 'blocked_removal old_profile_during_drain !old_single_entry_after_removal stable_updated_url verified_remaining_paths',
    'clean-lifecycle': 'matching_client_and_server_snapshots access_preserved publication_restored restored_paths.success',
    'happ-failover': 'success cached_backup_reached_exit publication_unavailable publication_restored profile_refreshed observed_start_with_reserve',
    'fixtures': '', 'geodata': '', 'happ-reference-core': '', 'happ-reference-dns': '',
}


def field(document, path):
    for part in path.split('.'):
        document = document[part]
    return document


def measurements(name, evidence):
    result = {}
    for requirement in CHECKS[name].split():
        path = requirement.lstrip('!')
        actual = field(evidence, path)
        if actual is not (not requirement.startswith('!')):
            raise ValueError('unexpected observation')
        result[path] = actual
    if name in ('entry-failover', 'exit-failover'):
        if not 0 <= evidence['recovery_seconds'] <= evidence['deadline_seconds']:
            raise ValueError('recovery outside deadline')
        result.update(recovery_seconds=evidence['recovery_seconds'], deadline_seconds=evidence['deadline_seconds'])
    if name in ('happ-reference-core', 'happ-reference-dns'):
        codes = [item['code'] for item in evidence['results']]
        if not codes or any(code != 0 for code in codes):
            raise ValueError('reference client failed')
        result['successful_requests'] = len(codes)
    zero_counts = {'exit-failover': ('foreign_direct_leaks',), 'publication-rollback': ('mixed_pairs', 'response_errors'),
                   'security-after-apply': ('repeat_changes',)}
    for key in zero_counts.get(name, ()):
        if evidence[key] != 0:
            raise ValueError('unexpected failure count')
        result[key] = 0
    if name == 'fixtures':
        for node in ('entry-1', 'exit-1'):
            if any(evidence[node][key] != 'success' for key in ('http', 'dns_tcp', 'dns_udp', 'doh')):
                raise ValueError('fixture unavailable')
        result['verified_nodes'] = 2
    if name == 'geodata':
        if set(evidence['files']) != {'geoip', 'geosite'} or set(evidence['validated_configs']) != {'entry-1', 'exit-1', 'client'}:
            raise ValueError('incomplete bundle')
        result['validated_configs'] = len(evidence['validated_configs'])
    if name in ('clean-lifecycle', 'retirement', 'managed-stop', 'happ-failover'):
        metrics = {'clean-lifecycle': ('clean_initial_nodes', 'expanded_nodes', 'remaining_nodes'),
                   'retirement': ('grace_seconds',), 'managed-stop': ('foreign_vms_unchanged', 'resumed_nodes'),
                   'happ-failover': ('primary_seconds', 'recovery_seconds')}
        for key in metrics[name]:
            value = evidence[key]
            if type(value) not in (int, float) or not 0 <= value <= 10 ** 9:
                raise ValueError('invalid measurement')
            result[key] = value
    if name == 'happ-provider':
        runtime = '\n'.join(evidence['recovered_provider_b']['runtime_events'])
        if not all(marker in runtime for marker in ('geosite.dat:B-LOCAL', 'geosite.dat:B-FOREIGN', 'geoip.dat:B-LOCAL')):
            raise ValueError('missing recovery evidence')
        result['provider_b_loaded_after_reconnect'] = True
        result['provider_b_http_sample'] = bool(evidence['recovered_provider_b']['system_http_sample_collected'])
    return result


def collect(directory):
    lab = directory / 'lab'
    state = read_private_json(directory / 'state.json')
    scenarios = {}
    versions = {'cli': __version__}
    version_fields = {'activation': {'server_xray': 'engine_version'},
                      'happ-failover': {'happ': 'version', 'happ_build': 'build', 'happ_xray': 'core'},
                      'happ-browser-dns': {'chrome': 'chrome_version'}}
    for name in CHECKS:
        path = lab / (name + '-check.json')
        try:
            evidence = read_private_json(path)
            for label, key in version_fields.get(name, {}).items():
                value = evidence[key]
                if not isinstance(value, str) or not re.fullmatch(r'[0-9]+(?:\.[0-9]+){0,3}', value):
                    raise ValueError('invalid version evidence')
                versions[label] = value
            scenarios[name] = {'status': 'passed', 'measurements': measurements(name, evidence),
                               'evidence_sha256': hashlib.sha256(path.read_bytes()).hexdigest()}
        except FileNotFoundError:
            scenarios[name] = {'status': 'not-run'}
        except (ValueError, KeyError, TypeError):
            scenarios[name] = {'status': 'failed'}
    revision = state['active_deployment']
    if not re.fullmatch(r'[a-f0-9]{64}', revision):
        raise ValueError('invalid deployed revision')
    report = {'schema_version': 1, 'generated_at': datetime.now(timezone.utc).isoformat(), 'versions': versions,
              'active_config_revision': revision, 'scope': 'Controlled Lima fixtures and the recorded macOS client build',
              'coverage': {'public_egress': 'not-tested', 'dpi': 'not-tested', 'isp_networks': 'not-tested',
                           'other_happ_builds': 'not-tested'}, 'scenarios': scenarios,
              'complete': all(item['status'] == 'passed' for item in scenarios.values())}
    payload = json.dumps(report)
    secrets = secret_values(state['service_secrets']) | set(state['access'])
    if URL.search(payload) or UUID.search(payload) or any(value in payload for value in secrets):
        raise ValueError('report privacy check failed')
    atomic_json(directory / 'acceptance.json', report)
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--state-dir', required=True, type=Path)
    report = collect(parser.parse_args().state_dir)
    print(json.dumps({key: item['status'] for key, item in report['scenarios'].items() if item['status'] != 'passed'}))
    raise SystemExit(0 if report['complete'] else 1)
