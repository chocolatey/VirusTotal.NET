using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using VirusTotalNET.Objects;

namespace VirusTotalNET.Tests
{
    /// <summary>
    /// URL scan and report tests against <see cref="MockVirusTotalServer"/>. They mirror the live
    /// UrlScanTests and UrlReportTests.
    /// </summary>
    [TestClass]
    public class UrlMockTests
    {
        private static MockVirusTotalServer _server;

        [ClassInitialize]
        public static void Initialize(TestContext context)
        {
            _server = new MockVirusTotalServer();
        }

        [ClassCleanup]
        public static void Cleanup()
        {
            _server.Dispose();
        }

        [TestInitialize]
        public void ResetServer()
        {
            _server.Reset();
        }

        [TestMethod]
        public void ScanUrl_ReturnsQueuedAndPostsTheNormalizedUrl()
        {
            _server.Respond("POST", "url/scan", 200, QueuedUrlScan("http://google.com/"));

            ScanResult result = _server.CreateClient().ScanUrl("google.com");

            Assert.AreEqual(ScanResponseCode.Queued, result.ResponseCode);
            //The service documents application/x-www-form-urlencoded as required for this endpoint.
            StringAssert.StartsWith(_server.Requests.Single().RequestMessage.Headers["Content-Type"].First(), "application/x-www-form-urlencoded");
            //The client adds the scheme when the URL has none.
            StringAssert.Contains(MockVirusTotalServer.BodyOf(_server.Requests.Single()), "url=http%3A%2F%2Fgoogle.com%2F");
        }

        [TestMethod]
        public void ScanUrls_ForSeveralUrls_ReturnsOneResultEach()
        {
            _server.Respond("POST", "url/scan", 200, "[" + QueuedUrlScan("http://google.se/") + "," + QueuedUrlScan("http://google.com/") + "]");

            List<ScanResult> results = _server.CreateClient().ScanUrls(new[] { "google.se", "http://google.com" });

            Assert.AreEqual(2, results.Count);
            Assert.IsTrue(results.All(r => r.ResponseCode == ScanResponseCode.Queued));
        }

        [TestMethod]
        public void GetUrlReport_ForAKnownUrl_ReturnsPresentReport()
        {
            _server.Respond("POST", "url/report", 200, @"{
                ""response_code"": 1,
                ""verbose_msg"": ""Scan finished, scan information embedded in this object"",
                ""resource"": ""http://google.com/"",
                ""url"": ""http://google.com/"",
                ""scan_id"": ""abc-1481000000"",
                ""scan_date"": ""2026-12-18 10:00:00"",
                ""positives"": 0,
                ""total"": 2,
                ""permalink"": ""https://www.virustotal.com/url/abc/analysis/1481000000/"",
                ""scans"": {
                    ""EngineOne"": { ""detected"": false, ""result"": ""clean site"" },
                    ""EngineTwo"": { ""detected"": false, ""result"": ""clean site"" }
                }
            }");

            UrlReport report = _server.CreateClient().GetUrlReport("google.com");

            Assert.AreEqual(ReportResponseCode.Present, report.ResponseCode);
            Assert.AreEqual("http://google.com/", report.URL);
            Assert.AreEqual(0, report.Positives);
            Assert.AreEqual(2, report.Total);
            Assert.AreEqual(2, report.Scans.Count);
        }

        [TestMethod]
        public void GetUrlReport_ForAnUnknownUrl_ReturnsNotPresentWithoutAScanId()
        {
            _server.Respond("POST", "url/report", 200, @"{ ""response_code"": 0, ""resource"": ""http://unknown.example/"", ""verbose_msg"": ""Resource does not exist in the dataset"" }");

            UrlReport report = _server.CreateClient().GetUrlReport("unknown.example");

            Assert.AreEqual(ReportResponseCode.NotPresent, report.ResponseCode);
            Assert.IsTrue(string.IsNullOrWhiteSpace(report.ScanId));
        }

        [TestMethod]
        public void GetUrlReport_AsksForAScanOnlyWhenToldTo()
        {
            _server.Respond("POST", "url/report", 200, @"{ ""response_code"": 1, ""scan_id"": ""abc-1481000000"" }");

            UrlReport report = _server.CreateClient().GetUrlReport("unknown.example", true);

            Assert.AreEqual(ReportResponseCode.Present, report.ResponseCode);
            Assert.IsFalse(string.IsNullOrWhiteSpace(report.ScanId));
            StringAssert.Contains(MockVirusTotalServer.BodyOf(_server.Requests.Single()), "scan=1");

            _server.Reset();
            _server.Respond("POST", "url/report", 200, @"{ ""response_code"": 0 }");

            _server.CreateClient().GetUrlReport("unknown.example");

            Assert.IsFalse(MockVirusTotalServer.BodyOf(_server.Requests.Single()).Contains("scan="));
        }

        [TestMethod]
        public void GetUrlReports_ForSeveralUrls_ReturnsOneReportEach()
        {
            _server.Respond("POST", "url/report", 200, @"[ { ""response_code"": 1, ""url"": ""http://google.se/"" }, { ""response_code"": 0 } ]");

            List<UrlReport> reports = _server.CreateClient().GetUrlReports(new[] { "google.se", "unknown.example" });

            Assert.AreEqual(2, reports.Count);
            Assert.AreEqual(ReportResponseCode.Present, reports[0].ResponseCode);
            Assert.AreEqual(ReportResponseCode.NotPresent, reports[1].ResponseCode);
        }

        [TestMethod]
        public void GetUrlReport_ForAnInvalidUrl_ThrowsWithoutCallingTheService()
        {
            //The client wraps the parse failure in a plain Exception that names the URL.
            Exception exception = Assert.ThrowsException<Exception>(() => _server.CreateClient().GetUrlReport("."));

            StringAssert.Contains(exception.Message, "error converting .");

            Assert.AreEqual(0, _server.Requests.Count());
        }

        private static string QueuedUrlScan(string url)
        {
            return @"{
                ""response_code"": 1,
                ""verbose_msg"": ""Scan request successfully queued, come back later for the report"",
                ""scan_id"": ""abc-1481000000"",
                ""scan_date"": ""2026-12-18 10:00:00"",
                ""url"": """ + url + @""",
                ""permalink"": ""https://www.virustotal.com/url/abc/analysis/1481000000/""
            }";
        }
    }
}