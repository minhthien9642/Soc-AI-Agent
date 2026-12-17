"""Run the existing dashboard against a dedicated local preview database.

Does not modify .env, production data, n8n or model installation. Qwen is opt-in;
the preview can only use the installed loopback model and local read-only tools.
"""
from __future__ import annotations

import argparse
import os
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
sys.dont_write_bytecode = True
sys.path.insert(0, str(ROOT / 'src'))
os.environ['LANGSMITH_TRACING'] = 'false'
os.environ['LANGCHAIN_TRACING_V2'] = 'false'

from socai.config import Settings, load_env_file

PREVIEW_ROOT = ROOT / 'data/preview-e2e'
DEFAULT_DB = PREVIEW_ROOT / 'soc-qwen-preview.sqlite3'


def preview_path(value):
    anchor = PREVIEW_ROOT.resolve()
    path = Path(value).resolve()
    if not anchor.is_relative_to(ROOT.resolve()) or not path.is_relative_to(anchor) or path == anchor:
        raise ValueError('Preview database must remain under project data/preview-e2e')
    if path.suffix != '.sqlite3':
        raise ValueError('Preview database must use the .sqlite3 suffix')
    protected = [ROOT / 'data/runtime/soc.sqlite3']
    configured = os.environ.get('SOC_RUNTIME_DB')
    if configured:
        candidate = Path(configured)
        protected.append(candidate if candidate.is_absolute() else ROOT / candidate)
    for target in protected:
        if path == target.resolve() or (path.exists() and target.exists() and path.samefile(target)):
            raise ValueError('Preview must not use the configured production database or its hard link')
    return path


def preview_settings(db, *, qwen):
    # Read existing local auth only; never bootstrap or print key values.
    load_env_file()
    settings = Settings(db_path=preview_path(db),
        api_key=os.environ.get('SOC_RUNTIME_API_KEY', ''),
        service_key=os.environ.get('SOC_RUNTIME_SERVICE_KEY', ''),
        audit_key=os.environ.get('SOC_RUNTIME_AUDIT_KEY', ''),
        model_provider='openai_compatible' if qwen else 'none',
        model_base_url='http://127.0.0.1:8081/v1', model_name='soc-qwen' if qwen else '',
        model_api_key='', external_enabled=False, vt_api_key='', abuseipdb_api_key='',
        allow_remote_model=False, store_redacted_prompts=True, max_prompt_chars=16000,
        model_context_tokens=8192, output_max_tokens=1800, request_timeout=120, run_deadline=600)
    settings.validate()
    return settings


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--port', type=int, default=18000)
    parser.add_argument('--db', type=Path, default=DEFAULT_DB)
    parser.add_argument('--qwen', action='store_true', help='Connect the installed Qwen server on loopback 8081')
    args = parser.parse_args()
    if not 1024 <= args.port <= 65535 or args.port in {5678, 8000, 8081}:
        parser.error('Use a dedicated preview port, e.g. 18000')
    settings = preview_settings(args.db, qwen=args.qwen)
    # Scope proxy changes to this preview process. No model prompt leaves loopback.
    for name in ('HTTP_PROXY', 'HTTPS_PROXY', 'ALL_PROXY', 'http_proxy', 'https_proxy', 'all_proxy'):
        os.environ.pop(name, None)
    os.environ['NO_PROXY'] = '127.0.0.1,localhost,::1'
    import uvicorn
    from socai.api.app import create_app
    print(f'Preview dashboard: http://127.0.0.1:{args.port}', flush=True)
    print(f'Private preview database: {settings.db_path}', flush=True)
    print(f'Model: {settings.model_name or "not configured"}; external tools disabled; no .env changes.', flush=True)
    print('Sign in with SOC_RUNTIME_API_KEY from your local .env. Never paste the key into chat.', flush=True)
    uvicorn.run(create_app(settings), host='127.0.0.1', port=args.port, workers=1, access_log=False, log_level='info')


if __name__ == '__main__':
    main()
