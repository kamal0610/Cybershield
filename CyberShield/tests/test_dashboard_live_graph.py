import os
import sys
import unittest
from unittest.mock import patch

sys.path.insert(0, os.path.dirname(os.path.dirname(__file__)))

import app as app_module
from app import app, init_db


class DashboardGraphTest(unittest.TestCase):
    def setUp(self):
        app.config['TESTING'] = True
        self.client = app.test_client()
        init_db()

    def test_graph_data_endpoint_returns_series(self):
        response = self.client.get('/dashboard/graph-data')

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertIn('labels', payload)
        self.assertIn('data', payload)
        self.assertEqual(len(payload['labels']), len(payload['data']))
        self.assertIsInstance(payload['data'], list)

    def test_incidents_endpoint_returns_items(self):
        response = self.client.get('/dashboard/incidents-data')

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertIsInstance(payload, list)

    def test_ids_monitor_endpoint_returns_summary(self):
        response = self.client.get('/live_ids/alerts')

        self.assertEqual(response.status_code, 200)
        payload = response.get_json()
        self.assertIn('summary', payload)
        self.assertIn('alerts', payload)
        self.assertIsInstance(payload['alerts'], list)

    def test_report_download_returns_csv_attachment(self):
        response = self.client.get('/report/download')

        self.assertEqual(response.status_code, 200)
        self.assertEqual(response.mimetype, 'text/csv')
        self.assertIn('attachment;', response.headers['Content-Disposition'])
        self.assertIn('CYBERSHIELD SECURITY REPORT', response.get_data(as_text=True))

    def test_analytics_page_shows_operational_sections(self):
        response = self.client.get('/analytics')

        self.assertEqual(response.status_code, 200)
        self.assertIn('Most frequently detected sources', response.get_data(as_text=True))

    def test_graph_helper_returns_zero_when_no_alerts(self):
        with patch.object(app_module, 'alerts', []):
            payload = app_module.build_dashboard_graph_data()

        self.assertTrue(all(value == 0 for value in payload['data']))


if __name__ == '__main__':
    unittest.main()
