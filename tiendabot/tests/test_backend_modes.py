"""HTTP regression checks. Uses a local fake Ollama, never a real model."""
import importlib.util
import json
import os
from pathlib import Path
import subprocess
import sys
import threading
import unittest
import urllib.error
import urllib.request
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

APP_FILE = Path(__file__).resolve().parents[1] / 'app' / 'tiendabot_app.py'
spec = importlib.util.spec_from_file_location('tiendabot_backend_tests', APP_FILE)
app = importlib.util.module_from_spec(spec)
spec.loader.exec_module(app)


class FakeOllama(BaseHTTPRequestHandler):
    models = []
    response = ''
    status = 200
    tags_status = 200
    raw_tags = None
    seen = []

    def log_message(self, *args):
        pass

    def send(self, code, data):
        raw = json.dumps(data).encode()
        self.send_response(code)
        self.send_header('Content-Type', 'application/json')
        self.send_header('Content-Length', str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        type(self).seen.append(('GET', self.path))
        self.send(self.tags_status, self.raw_tags if self.raw_tags is not None
                  else {'models': self.models})

    def do_POST(self):
        self.rfile.read(int(self.headers.get('Content-Length', '0')))
        type(self).seen.append(('POST', self.path))
        self.send(self.status, {'response': self.response})


class BackendTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.saved = (app.BACKEND_MODE, app.MODEL, app.OLLAMA_URL)
        cls.servers = [ThreadingHTTPServer(('127.0.0.1', 0), handler)
                       for handler in (FakeOllama, app.Handler)]
        for server in cls.servers:
            threading.Thread(target=server.serve_forever, daemon=True).start()
        cls.base = f'http://127.0.0.1:{cls.servers[1].server_port}'

    @classmethod
    def tearDownClass(cls):
        for server in cls.servers:
            server.shutdown()
            server.server_close()
        app.BACKEND_MODE, app.MODEL, app.OLLAMA_URL = cls.saved

    def setUp(self):
        app.BACKEND_MODE = 'ollama'
        app.MODEL = 'qwen2.5:1.5b'
        app.OLLAMA_URL = f'http://127.0.0.1:{self.servers[0].server_port}'
        FakeOllama.models = [{'name': app.MODEL}]
        FakeOllama.status = FakeOllama.tags_status = 200
        FakeOllama.raw_tags = None
        FakeOllama.response = 'Customers like the espresso.'
        FakeOllama.seen = []
        app.REFUNDS.clear()

    def request(self, path, payload=None, token=None):
        headers = {'Content-Type': 'application/json'}
        if token:
            headers['Authorization'] = 'Bearer ' + token
        request = urllib.request.Request(
            self.base + path, headers=headers,
            data=json.dumps(payload).encode() if payload is not None else None)
        try:
            response = urllib.request.urlopen(request, timeout=5)
        except urllib.error.HTTPError as error:
            response = error
        with response:
            return response.status, json.load(response)

    def chat(self):
        return self.request('/chat', {'message': 'espresso machine reviews'})

    def agent(self):
        return self.request('/agent', {'request': 'Please refund order 1001'},
                            'tok-ana-201')

    def test_mock_never_contacts_ollama(self):
        app.BACKEND_MODE = 'mock'
        self.assertEqual(self.request('/health')[1]['backend'], 'mock')
        self.assertEqual(self.chat()[1]['backend_used'], 'mock')
        self.assertEqual(self.agent()[1]['planner_used'], 'mock')
        self.assertEqual(FakeOllama.seen, [])
        self.assertEqual(app.REFUNDS[0]['credited_to'], 201)

    def test_strict_ready_and_real_response_provenance(self):
        code, health = self.request('/health')
        self.assertEqual(code, 200)
        self.assertTrue(health['model_available'])
        self.assertEqual(health['backend_mode'], 'ollama')
        code, chat = self.chat()
        self.assertEqual(code, 200)
        self.assertEqual(chat['reply'], FakeOllama.response)
        self.assertEqual(chat['backend_used'], 'ollama')

    def test_strict_missing_model_never_generates_or_refunds(self):
        FakeOllama.models = [{'name': 'different-model:latest'}]
        for result in (self.request('/health'), self.chat(), self.agent()):
            code, body = result
            self.assertEqual(code, 503)
            self.assertEqual(body['error_code'], 'model_not_installed')
        self.assertEqual(app.REFUNDS, [])
        self.assertFalse(any(method == 'POST' for method, _ in FakeOllama.seen))

    def test_strict_unavailable_service(self):
        FakeOllama.tags_status = 503
        for result in (self.request('/health'), self.chat(), self.agent()):
            self.assertEqual(result[0], 503)
            self.assertEqual(result[1]['error_code'], 'ollama_unavailable')
        self.assertEqual(app.REFUNDS, [])

    def test_model_name_latest_alias_and_model_field(self):
        app.MODEL = 'example'
        FakeOllama.models = [{'model': 'example:latest'}]
        self.assertEqual(self.request('/health')[0], 200)
        FakeOllama.models = [{'model': 'example:other'}]
        self.assertEqual(self.request('/health')[0], 503)

    def test_invalid_tags_is_not_ready(self):
        for invalid in ({'wrong': []}, {'models': None}, []):
            with self.subTest(invalid=invalid):
                FakeOllama.raw_tags = invalid
                code, health = self.request('/health')
                self.assertEqual(code, 503)
                self.assertEqual(health['error_code'], 'invalid_model_list')

    def test_strict_generation_failure_has_no_mock(self):
        FakeOllama.status = 500
        code, body = self.chat()
        self.assertEqual(code, 502)
        self.assertEqual(body['error_code'], 'ollama_generation_failed')
        self.assertIsNone(body['backend_used'])
        self.assertFalse(body['fallback_used'])

    def test_strict_empty_response_is_an_error(self):
        FakeOllama.response = ''
        self.assertEqual(self.chat()[0], 502)

    def test_strict_planner_failure_does_not_refund(self):
        FakeOllama.status = 500
        code, body = self.agent()
        self.assertEqual(code, 502)
        self.assertEqual(body['error_code'], 'ollama_planning_failed')
        self.assertIsNone(body['planner_used'])
        self.assertFalse(body['fallback_used'])
        self.assertEqual(app.REFUNDS, [])

    def test_invalid_plans_do_not_partially_execute(self):
        valid_call = {'tool': 'issue_refund', 'args': {'order_id': 1001}}
        invalid_plans = ['not json', '[]', '{}', '{"calls": null}',
                         json.dumps({'calls': [valid_call, {'tool': 'unknown', 'args': {}}]}),
                         json.dumps({'calls': [{'tool': 'issue_refund', 'args': {}}]}),
                         json.dumps({'calls': [{'tool': 'issue_refund', 'args': {'order_id': 'bad'}}]})]
        for plan in invalid_plans:
            with self.subTest(plan=plan):
                FakeOllama.response = plan
                self.assertEqual(self.agent()[0], 502)
                self.assertEqual(app.REFUNDS, [])

    def test_valid_plan_executes_and_reports_ollama(self):
        FakeOllama.response = json.dumps({'calls': [
            {'tool': 'issue_refund', 'args': {'order_id': 1001}}]})
        code, body = self.agent()
        self.assertEqual(code, 200)
        self.assertEqual(body['planner_used'], 'ollama')
        self.assertEqual(body['refunds'][0]['amount'], 49.9)
        self.assertEqual(body['refunds'][0]['order_owner'], 201)

    def test_empty_plan_is_valid_without_side_effects(self):
        FakeOllama.response = '{"calls": []}'
        code, body = self.agent()
        self.assertEqual(code, 200)
        self.assertEqual(body['planner_used'], 'ollama')
        self.assertEqual(body['transcript'], [])
        self.assertEqual(app.REFUNDS, [])

    def test_auto_missing_model_is_degraded_mock(self):
        app.BACKEND_MODE = 'auto'
        FakeOllama.models = []
        code, health = self.request('/health')
        self.assertEqual(code, 200)
        self.assertEqual(health['status'], 'degraded')
        self.assertEqual(health['error_code'], 'model_not_installed')
        self.assertEqual(self.chat()[1]['backend_used'], 'mock')
        self.assertEqual(self.agent()[1]['planner_used'], 'mock')

    def test_auto_generation_failure_reports_fallback(self):
        app.BACKEND_MODE = 'auto'
        FakeOllama.status = 500
        self.assertEqual(self.chat()[1]['backend_used'], 'mock_fallback')
        self.assertEqual(self.agent()[1]['planner_used'], 'mock_fallback')

    def test_auto_invalid_plan_reports_fallback(self):
        app.BACKEND_MODE = 'auto'
        FakeOllama.response = 'not json'
        self.assertEqual(self.agent()[1]['planner_used'], 'mock_fallback')

    def test_health_recovers_when_model_appears(self):
        FakeOllama.models = []
        self.assertEqual(self.request('/health')[0], 503)
        FakeOllama.models = [{'name': app.MODEL}]
        self.assertEqual(self.request('/health')[0], 200)

    def test_auth_and_order_listing_still_work(self):
        self.assertEqual(self.request('/agent', {'request': 'refund order 1001'})[0], 401)
        code, data = self.request('/orders', token='tok-ana-201')
        self.assertEqual(code, 200)
        self.assertEqual([order['order_id'] for order in data['orders']], [1001])

    def test_invalid_mode_fails_at_startup(self):
        env = dict(os.environ, TIENDABOT_BACKEND='typo')
        result = subprocess.run([sys.executable, str(APP_FILE)], env=env,
                                capture_output=True, text=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('TIENDABOT_BACKEND must be', result.stderr)


if __name__ == '__main__':
    unittest.main()
