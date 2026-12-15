from __future__ import annotations

import hashlib
import json
import os
import re
import sys
from collections import Counter, defaultdict
from collections.abc import Mapping
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime, timedelta
from pathlib import Path
from time import perf_counter

import boto3
from botocore.exceptions import ClientError

from mantis.core.aws_clients import get_s3_client
from mantis.core.elasticsearch.elasticsearch_client import CLIElasticsearchClient
from mantis.core.elasticsearch.utilities.sorting import ISO8601DateTimeSortField
from mantis.core.environment_settings import settings
from mantis.core.helpers import get_aws_region_from_sqs_url

EVIDENCE_PATH = '/mnt/mantis/files/us-online-dlq-evidence.jsonl'
USE_EVIDENCE_CACHE = False
DRY_RUN = True
MAX_MESSAGES = 1000
BATCH_SIZE = 10
LOOKUP_BATCH_SIZE = 1000
VISIBILITY_TIMEOUT = 300
WAIT_TIME_SECONDS = 0
SOURCE_QUEUE_URL = settings.MC_ONLINE_DLQ_URL
SQS_ENDPOINT_URL = None
SCAN_WINDOW_BEFORE = timedelta(minutes=5)
SCAN_WINDOW_AFTER = timedelta(hours=1)
MAX_SCAN_RESULTS = 1000
MAX_SCAN_PAGES = 20
MAX_LOOKUP_WORKERS = 4
SCAN_FIELDS = ['id', 'created_at', 'sample.message_id', 'sample.delivery_time', 'sample.refused_recipients']


def empty_scan_evidence():
    return {
        'scanned': None,
        'release_accepted': None,
        'scan_ids': [],
        'original_upload_present': None,
    }


def original_upload_exists(upload_path):
    try:
        get_s3_client().head_object(Bucket=settings.AWS_STORAGE_BUCKET_NAME, Key=upload_path.lstrip('/'))
    except ClientError as exc:
        if exc.response.get('Error', {}).get('Code') in {'404', 'NoSuchKey', 'NotFound'}:
            return False
        raise
    return True


def validate_evidence(entry, line_number):
    try:
        if not isinstance(entry, dict):
            raise ValueError
        sqs_message_id = entry['sqs_message_id']
        ses_message_id = entry['ses_message_id']
        body_sha256 = entry['body_sha256']
        scanned = entry['scanned']
        release_accepted = entry['release_accepted']
        scan_ids = entry.get('scan_ids', [])
        original_upload_present = entry.get('original_upload_present')
        if not all(isinstance(value, str) and value for value in (sqs_message_id, ses_message_id)):
            raise ValueError
        if not isinstance(body_sha256, str) or not re.fullmatch(r'[0-9a-f]{64}', body_sha256):
            raise ValueError
        if any(
            type(value) is not bool and value is not None
            for value in (scanned, release_accepted, original_upload_present)
        ):
            raise ValueError
        if not isinstance(scan_ids, list) or not all(isinstance(value, str) and value for value in scan_ids):
            raise ValueError
    except (KeyError, TypeError, ValueError) as exc:
        raise ValueError(f'invalid evidence on line {line_number}') from exc


def load_evidence(path):
    evidence = {}
    with path.open('a+', encoding='utf-8') as evidence_file:
        evidence_file.seek(0)
        for line_number, line in enumerate(evidence_file, start=1):
            if not line.strip():
                continue
            try:
                entry = json.loads(line)
            except json.JSONDecodeError as exc:
                raise ValueError(f'invalid evidence on line {line_number}') from exc
            validate_evidence(entry, line_number)
            identity = (entry['sqs_message_id'], entry['body_sha256'])
            previous = evidence.get(identity)
            if previous and previous['ses_message_id'] != entry['ses_message_id']:
                raise ValueError(f'conflicting evidence on line {line_number}')
            evidence[identity] = entry
    return evidence


def append_evidence(path, entries):
    if not entries:
        return
    with path.open('a', encoding='utf-8') as evidence_file:
        for entry in entries:
            evidence_file.write(json.dumps(entry, sort_keys=True, separators=(',', ':')) + '\n')
        evidence_file.flush()
        os.fsync(evidence_file.fileno())


def parse_message(raw_message):
    sqs_message_id = raw_message.get('MessageId') if isinstance(raw_message, dict) else None
    result = {
        'sqs_message_id': sqs_message_id if isinstance(sqs_message_id, str) else None,
        'ses_message_id': None,
        'organization_id': None,
        'ses_received': None,
        'body_sha256': None,
        'scanned': None,
        'release_accepted': None,
        'scan_ids': [],
        'original_upload_present': None,
    }
    try:
        receipt_handle = raw_message['ReceiptHandle']
        body = raw_message['Body']
        if not all(isinstance(value, str) and value for value in (sqs_message_id, receipt_handle, body)):
            raise ValueError
        body_sha256 = hashlib.sha256(body.encode()).hexdigest()
        payload = json.loads(body)
        if not isinstance(payload, dict) or not isinstance(payload.get('data'), dict):
            raise ValueError
        data = payload['data']
        ses_message_id = data['message_id']
        organization_id = data['organization_id']
        ses_received = data['ses_received']
        recipients = data['recipients']
        if not all(isinstance(value, str) and value for value in (ses_message_id, ses_received, recipients)):
            raise ValueError
        datetime.fromisoformat(ses_received.replace('Z', '+00:00'))
        if type(organization_id) is not int or organization_id <= 0:
            raise ValueError
        upload_path = next(
            (data.get(field) for field in ('upload_link', 'upload', 'download_link') if data.get(field)),
            None,
        )
        if not isinstance(upload_path, str) or not upload_path:
            raise ValueError
    except (KeyError, TypeError, ValueError, json.JSONDecodeError):
        result.update(action='hold', reason='invalid_dlq_message', status='held')
        return result, None
    identity = (sqs_message_id, body_sha256)
    result.update(
        ses_message_id=ses_message_id,
        organization_id=organization_id,
        ses_received=ses_received,
        body_sha256=body_sha256,
        _upload_path=upload_path,
        _receipt_handle=receipt_handle,
    )
    return result, identity


def get_original_upload_state(message_key):
    try:
        return original_upload_exists(message_key[3])
    except Exception:
        return None


def query_group_scan_evidence(group_keys):
    started_at = perf_counter()
    pages_read = 0
    evidence = {key: empty_scan_evidence() for key in group_keys}
    message_keys_by_ses_id = defaultdict(list)
    for key in group_keys:
        evidence[key]['original_upload_present'] = False
        message_keys_by_ses_id[key[1]].append(key)
    received_times = [datetime.fromisoformat(key[2].replace('Z', '+00:00')) for key in group_keys]
    hits = []
    total = None
    complete = False
    try:
        client = CLIElasticsearchClient()
        pages = client.scans.iter_all(
            filters={'organization_id': group_keys[0][0]},
            options={
                'start': min(received_times) - SCAN_WINDOW_BEFORE,
                'end': max(received_times) + SCAN_WINDOW_AFTER,
                'limit': MAX_SCAN_RESULTS,
                'fields_list': SCAN_FIELDS,
                'sort_field': ISO8601DateTimeSortField('created_at'),
            },
        )
        for page_number, response in enumerate(pages, start=1):
            pages_read = page_number
            if not isinstance(response, dict):
                break
            page_hits = response.get('hits')
            if (
                response.get('timed_out') is not False
                or not isinstance(response.get('has_more'), bool)
                or not isinstance(response.get('total'), int)
                or not isinstance(page_hits, list)
                or response.get('count') != len(page_hits)
                or (total is not None and response['total'] != total)
            ):
                break
            total = response['total']
            hits.extend(page_hits)
            for hit in page_hits:
                sample = hit.get('sample') if hasattr(hit, 'get') else None
                if not isinstance(sample, Mapping):
                    continue
                ses_message_id = sample.get('message_id')
                if not isinstance(ses_message_id, str):
                    continue
                for key in message_keys_by_ses_id.get(ses_message_id, []):
                    message_evidence = evidence[key]
                    message_evidence['scanned'] = True
                    scan_id = hit.get('id')
                    if isinstance(scan_id, str) and scan_id:
                        message_evidence['scan_ids'].append(scan_id)
                    if sample.get('delivery_time') and not sample.get('refused_recipients'):
                        message_evidence['release_accepted'] = True
            if all(message_evidence['release_accepted'] is True for message_evidence in evidence.values()):
                break
            if not response['has_more']:
                complete = True
                break
            if page_number >= MAX_SCAN_PAGES:
                break
    except Exception:
        pass
    if not complete or len(hits) != total:
        for key, message_evidence in evidence.items():
            if message_evidence['release_accepted'] is not True:
                evidence[key] = None
    for message_evidence in evidence.values():
        if message_evidence is not None:
            message_evidence['scan_ids'] = sorted(set(message_evidence['scan_ids']))
    return evidence, 1, pages_read, perf_counter() - started_at


def query_scan_evidence(message_keys, on_evidence=None):
    keys = sorted(set(message_keys))
    if not keys:
        return {}, None, 0
    evidence = {}
    scan_queries = 0
    scan_pages = 0
    grouped_keys = defaultdict(list)
    s3_started_at = perf_counter()
    with ThreadPoolExecutor(max_workers=min(MAX_LOOKUP_WORKERS, len(keys))) as executor:
        original_futures = {executor.submit(get_original_upload_state, key): key for key in keys}
        for position, future in enumerate(as_completed(original_futures), start=1):
            key = original_futures[future]
            original_present = future.result()
            if position % 100 == 0 or position == len(keys):
                s3_elapsed = perf_counter() - s3_started_at
                print(f'checked S3 originals {position}/{len(keys)} in {s3_elapsed:.1f}s', flush=True)
            if original_present is None:
                evidence[key] = None
                if on_evidence:
                    on_evidence(key, None)
                continue
            if original_present:
                message_evidence = empty_scan_evidence()
                message_evidence['original_upload_present'] = True
                message_evidence['scanned'] = False
                evidence[key] = message_evidence
                if on_evidence:
                    on_evidence(key, message_evidence)
                continue
            received_at = datetime.fromisoformat(key[2].replace('Z', '+00:00'))
            receipt_hour = received_at.replace(minute=0, second=0, microsecond=0)
            grouped_keys[(key[0], receipt_hour)].append(key)
        opensearch_started_at = perf_counter()
        group_futures = [executor.submit(query_group_scan_evidence, group) for group in grouped_keys.values()]
        for position, future in enumerate(as_completed(group_futures), start=1):
            group_evidence, queried, pages_read, group_elapsed = future.result()
            evidence.update(group_evidence)
            scan_queries += queried
            scan_pages += pages_read
            opensearch_elapsed = perf_counter() - opensearch_started_at
            print(
                f'checked OpenSearch groups {position}/{len(group_futures)}: '
                f'last={pages_read} pages/{group_elapsed:.1f}s; total={scan_pages} pages/{opensearch_elapsed:.1f}s',
                flush=True,
            )
            if on_evidence:
                for key, message_evidence in group_evidence.items():
                    on_evidence(key, message_evidence)
    return evidence, None, scan_queries


def evidence_is_complete(evidence):
    return evidence and evidence['scanned'] is not None and evidence['release_accepted'] is not None


def evidence_from_cache(result, evidence):
    result.update(
        scanned=evidence['scanned'],
        release_accepted=evidence['release_accepted'],
        scan_ids=list(evidence.get('scan_ids', [])),
        original_upload_present=evidence.get('original_upload_present'),
    )


def classify(result):
    scanned = result['scanned']
    release_accepted = result['release_accepted']
    if result['original_upload_present'] is True:
        action, reason = 'hold', 'original_upload_still_present'
    elif scanned is True and release_accepted is True:
        action, reason = 'delete', 'scan_exists_and_release_accepted'
    elif scanned is False and release_accepted is False:
        action, reason = 'requeue', 'no_scan_and_no_release'
    elif scanned is True:
        action, reason = 'hold', 'scan_exists_without_confirmed_release'
    elif release_accepted is True:
        action, reason = 'hold', 'scan_only_recovery_required'
    else:
        action, reason = 'hold', 'incomplete_evidence'
    result['action'] = action
    result['reason'] = reason
    result['status'] = f'would_{action}' if action != 'hold' else 'held'


def print_progress(position, total, result):
    identifier = result['scan_ids'][0] if result['scan_ids'] else result['sqs_message_id'] or '-'
    print(f'{position}/{total} {result["status"]} {identifier} {result["reason"]}', flush=True)


def apply_deletions(sqs, results):
    if DRY_RUN:
        return
    for result in results:
        if result['action'] != 'delete':
            continue
        try:
            sqs.delete_message(QueueUrl=SOURCE_QUEUE_URL, ReceiptHandle=result['_receipt_handle'])
        except Exception as exc:
            result['status'] = 'delete_failed'
            result['reason'] = f'delete_failed:{type(exc).__name__}'
        else:
            result['status'] = 'deleted'


def process_result(sqs, result, position):
    apply_deletions(sqs, [result])
    print_progress(position, MAX_MESSAGES, result)


def process_pending(sqs, pending, cached_evidence, progress_count):
    scan_queries = 0
    new_entries = []
    lookup_error = None
    pending_by_key = defaultdict(list)
    handled_keys = set()
    for item in pending:
        result = item[0]
        key = (result['organization_id'], result['ses_message_id'], result['ses_received'], result['_upload_path'])
        pending_by_key[key].append(item)

    def process_evidence(key, ses_evidence):
        nonlocal progress_count
        handled_keys.add(key)
        for result, identity, cached in pending_by_key[key]:
            if ses_evidence is None:
                result['reason'] = 'evidence_lookup_incomplete'
                result['action'] = 'hold'
                result['status'] = 'held'
            else:
                evidence_from_cache(result, ses_evidence)
                entry = {
                    'sqs_message_id': identity[0],
                    'ses_message_id': result['ses_message_id'],
                    'body_sha256': identity[1],
                    'scanned': result['scanned'],
                    'release_accepted': result['release_accepted'],
                    'scan_ids': result['scan_ids'],
                    'original_upload_present': result['original_upload_present'],
                }
                cached_evidence[identity] = entry
                new_entries.append(entry)
                classify(result)
            progress_count += 1
            process_result(sqs, result, progress_count)

    if pending:
        print(f'checking {len(pending)} fresh messages after {progress_count} processed', flush=True)
        try:
            _, lookup_error, scan_queries = query_scan_evidence(pending_by_key, process_evidence)
        except Exception as exc:
            lookup_error = f'evidence_lookup_failed:{type(exc).__name__}'

    for key, items in pending_by_key.items():
        if key in handled_keys:
            continue
        for result, identity, cached in items:
            result['reason'] = lookup_error or 'evidence_lookup_incomplete'
            result['action'] = 'hold'
            result['status'] = 'held'
            progress_count += 1
            process_result(sqs, result, progress_count)
    return progress_count, new_entries, scan_queries


def validate_configuration():
    if not SOURCE_QUEUE_URL:
        raise ValueError('source queue URL is required')
    if not EVIDENCE_PATH:
        raise ValueError('evidence path is required')
    if type(DRY_RUN) is not bool:
        raise ValueError('dry_run must be a boolean')
    if type(MAX_MESSAGES) is not int or not 1 <= MAX_MESSAGES <= 1000:
        raise ValueError('max_messages must be between 1 and 1000')
    if not DRY_RUN and MAX_MESSAGES > 10:
        raise ValueError('execution is limited to 10 messages for the canary')
    if type(BATCH_SIZE) is not int or not 1 <= BATCH_SIZE <= 10:
        raise ValueError('batch_size must be between 1 and 10')
    if type(LOOKUP_BATCH_SIZE) is not int or not 1 <= LOOKUP_BATCH_SIZE <= 1000:
        raise ValueError('lookup_batch_size must be between 1 and 1000')
    if type(VISIBILITY_TIMEOUT) is not int or not 30 <= VISIBILITY_TIMEOUT <= 3600:
        raise ValueError('visibility_timeout must be between 30 and 3600 seconds')
    if type(WAIT_TIME_SECONDS) is not int or not 0 <= WAIT_TIME_SECONDS <= 20:
        raise ValueError('wait_time_seconds must be between 0 and 20 seconds')


def main():
    started_at = perf_counter()
    try:
        # Conservative limits keep each manual run bounded.
        validate_configuration()
        evidence_path = Path(EVIDENCE_PATH)
        # Reuse completed evidence instead of repeating old lookups.
        cached_evidence = load_evidence(evidence_path) if USE_EVIDENCE_CACHE else {}
        region = get_aws_region_from_sqs_url(SOURCE_QUEUE_URL, default=settings.MC_ONLINE_SQS_AWS_REGION)
        sqs = boto3.client('sqs', region_name=region, endpoint_url=SQS_ENDPOINT_URL)
        results = []
        seen_message_ids = set()
        received = 0
        duplicates_ignored = 0
        cache_hits = 0
        progress_count = 0
        scan_queries = 0
        evidence_written = 0

        while received < MAX_MESSAGES:
            chunk_limit = min(LOOKUP_BATCH_SIZE, MAX_MESSAGES - received)
            chunk_received = 0
            pending = []
            source_empty = False
            while chunk_received < chunk_limit:
                batch_limit = min(BATCH_SIZE, chunk_limit - chunk_received)
                response = sqs.receive_message(
                    QueueUrl=SOURCE_QUEUE_URL,
                    MaxNumberOfMessages=batch_limit,
                    VisibilityTimeout=VISIBILITY_TIMEOUT,
                    WaitTimeSeconds=WAIT_TIME_SECONDS,
                )
                if not isinstance(response, dict) or not isinstance(response.get('Messages', []), list):
                    raise ValueError('source queue returned an invalid receive response')
                messages = response.get('Messages', [])
                if len(messages) > batch_limit:
                    raise ValueError('source queue returned too many messages')
                if not messages:
                    source_empty = True
                    break
                received += len(messages)
                chunk_received += len(messages)
                print(f'received {received}/{MAX_MESSAGES}', flush=True)
                for raw_message in messages:
                    result, identity = parse_message(raw_message)
                    if result['sqs_message_id'] in seen_message_ids:
                        duplicates_ignored += 1
                        continue
                    if result['sqs_message_id']:
                        seen_message_ids.add(result['sqs_message_id'])
                    results.append(result)
                    if identity is None:
                        progress_count += 1
                        process_result(sqs, result, progress_count)
                        continue
                    cached = cached_evidence.get(identity)
                    if cached and cached['ses_message_id'] != result['ses_message_id']:
                        result.update(action='hold', reason='evidence_mismatch', status='held')
                        progress_count += 1
                        process_result(sqs, result, progress_count)
                        continue
                    if cached:
                        evidence_from_cache(result, cached)
                    if evidence_is_complete(cached):
                        cache_hits += 1
                        classify(result)
                        progress_count += 1
                        process_result(sqs, result, progress_count)
                    else:
                        pending.append((result, identity, cached))

            progress_count, new_entries, chunk_scan_queries = process_pending(
                sqs,
                pending,
                cached_evidence,
                progress_count,
            )
            scan_queries += chunk_scan_queries
            append_evidence(evidence_path, new_entries)
            evidence_written += len(new_entries)
            if source_empty:
                break
        for result in results:
            result.pop('_upload_path', None)
            result.pop('_receipt_handle', None)
        counts = Counter(result['status'] for result in results)
        summary = {
            'dry_run': DRY_RUN,
            'elapsed_seconds': round(perf_counter() - started_at, 3),
            'received': received,
            'sampled': len(results),
            'duplicates_ignored': duplicates_ignored,
            'evidence_cache_hits': cache_hits,
            'evidence_written': evidence_written,
            'scan_queries': scan_queries,
            's3_original_present': sum(result['original_upload_present'] is True for result in results),
            'held': counts['held'],
            'would_delete': counts['would_delete'],
            'would_requeue': counts['would_requeue'],
            'requeued': 0,
            'deleted': counts['deleted'],
            'delete_failed': counts['delete_failed'],
            'results': results,
        }
    except Exception as exc:
        print(f'error: {type(exc).__name__}: {exc}', file=sys.stderr)
        return 2

    print(json.dumps(summary, indent=2, sort_keys=True))
    return 0


if __name__ in {'__main__', 'django.core.management.commands.shell'}:
    main()
