"""Check the normative user revocation schema together with semantic fixtures."""
import importlib.util
import json
from pathlib import Path
from jsonschema import Draft202012Validator

ROOT = Path(__file__).resolve().parents[1]
schema = json.loads((ROOT / 'docs/user-revocations.schema.json').read_text(encoding='utf-8'))
Draft202012Validator.check_schema(schema)
validator = Draft202012Validator(schema)
folder = ROOT / 'tests/fixtures/revocations/v1'
spec = importlib.util.spec_from_file_location('revocation_vectors', folder / 'verify.py')
module = importlib.util.module_from_spec(spec)
spec.loader.exec_module(module)
module.main()
fixtures = json.loads((folder / 'responses.json').read_text(encoding='utf-8'))
for response in fixtures['positive']:
    validator.validate(response)
print('PASS: user revocation Draft 2020-12 schema and positive fixtures')
