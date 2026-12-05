"""Validate normative credential schema and independently checked corpus."""
import importlib.util
import json
from pathlib import Path
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
schema = json.loads((ROOT / 'docs/credential-revocations.schema.json').read_text(encoding='utf-8'))
Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(schema)
folder = ROOT / 'tests/fixtures/credential-revocations/v1'
spec = importlib.util.spec_from_file_location('credential_vectors', folder / 'verify.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.main()
fixtures = json.loads((folder / 'responses.json').read_text(encoding='utf-8'))
for response in fixtures['positive']:
    validator.validate(response)
print('PASS: credential revocation Draft 2020-12 schema and positive fixtures')
