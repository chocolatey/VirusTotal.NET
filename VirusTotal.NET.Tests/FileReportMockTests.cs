using System;
using System.Collections.Generic;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using VirusTotalNET.Exceptions;
using VirusTotalNET.Objects;

namespace VirusTotalNET.Tests
{
    /// <summary>
    /// File report tests against <see cref="MockVirusTotalServer"/> instead of the live service. They mirror
    /// the live FileReportTests.
    /// </summary>
    [TestClass]
    public class FileReportMockTests
    {
        private const string Md5 = MockVirusTotalServer.EicarMd5;
        private const string Sha256 = MockVirusTotalServer.EicarSha256;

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
        public void GetFileReport_ForKnownResource_ReturnsPresentReport()
        {
            _server.Respond("POST", "file/report", 200, @"{
                ""response_code"": 1,
                ""verbose_msg"": ""Scan finished, information embedded"",
                ""resource"": """ + Md5 + @""",
                ""scan_id"": """ + Sha256 + @"-1481000000"",
                ""md5"": """ + Md5 + @""",
                ""sha1"": """ + MockVirusTotalServer.EicarSha1 + @""",
                ""sha256"": """ + Sha256 + @""",
                ""scan_date"": ""2026-12-18 10:00:00"",
                ""positives"": 2,
                ""total"": 3,
                ""permalink"": ""https://www.virustotal.com/file/" + Sha256 + @"/analysis/1481000000/"",
                ""scans"": {
                    ""EngineOne"": { ""detected"": true, ""version"": ""1.0"", ""result"": ""EICAR-Test-File"", ""update"": ""20261218"" },
                    ""EngineTwo"": { ""detected"": true, ""version"": ""2.0"", ""result"": ""Eicar"", ""update"": ""20261218"" },
                    ""EngineThree"": { ""detected"": false, ""version"": ""3.0"", ""result"": null, ""update"": ""20261218"" }
                }
            }");

            FileReport report = _server.CreateClient().GetFileReport(Md5);

            Assert.AreEqual(ReportResponseCode.Present, report.ResponseCode);
            Assert.AreEqual(Md5, report.MD5);
            Assert.AreEqual(Sha256, report.SHA256);
            Assert.AreEqual(2, report.Positives);
            Assert.AreEqual(3, report.Total);
            Assert.AreEqual(new DateTime(2026, 12, 18, 10, 0, 0), report.ScanDate);
            Assert.AreEqual(3, report.Scans.Count);
            Assert.IsTrue(report.Scans["EngineOne"].Detected);
            Assert.IsFalse(report.Scans["EngineThree"].Detected);
        }

        [TestMethod]
        public void GetFileReport_ForUnknownResource_ReturnsNotPresent()
        {
            _server.Respond("POST", "file/report", 200, @"{ ""response_code"": 0, ""resource"": """ + Md5 + @""", ""verbose_msg"": ""The requested resource is not among the finished, queued or pending scans"" }");

            FileReport report = _server.CreateClient().GetFileReport(Md5);

            Assert.AreEqual(ReportResponseCode.NotPresent, report.ResponseCode);
        }

        [TestMethod]
        public void GetFileReport_ForQueuedResource_ReturnsStillQueued()
        {
            _server.Respond("POST", "file/report", 200, @"{ ""response_code"": -2, ""resource"": """ + Sha256 + @"-1481000000"", ""verbose_msg"": ""Your resource is queued for analysis"" }");

            FileReport report = _server.CreateClient().GetFileReport(Sha256 + "-1481000000");

            Assert.AreEqual(ReportResponseCode.StillQueued, report.ResponseCode);
        }

        [TestMethod]
        public void GetFileReports_ForSeveralResources_ReturnsOneReportEach()
        {
            _server.Respond("POST", "file/report", 200, @"[
                { ""response_code"": 1, ""resource"": """ + Md5 + @""", ""positives"": 2, ""total"": 3 },
                { ""response_code"": 0, ""resource"": """ + Sha256 + @""", ""verbose_msg"": ""not found"" }
            ]");

            List<FileReport> reports = _server.CreateClient().GetFileReports(new[] { Md5, Sha256 });

            Assert.AreEqual(2, reports.Count);
            Assert.AreEqual(ReportResponseCode.Present, reports[0].ResponseCode);
            Assert.AreEqual(ReportResponseCode.NotPresent, reports[1].ResponseCode);
        }

        [TestMethod]
        public void GetFileReport_PostsTheApiKeyAndTheResource()
        {
            _server.Respond("POST", "file/report", 200, @"{ ""response_code"": 0 }");

            _server.CreateClient().GetFileReport(Md5);

            var entry = _server.Requests.Single();
            Assert.AreEqual("POST", entry.RequestMessage.Method);
            Assert.AreEqual("/vtapi/v2/file/report", entry.RequestMessage.Path);
            StringAssert.Contains(MockVirusTotalServer.BodyOf(entry), "apikey=" + MockVirusTotalServer.ApiKey);
            StringAssert.Contains(MockVirusTotalServer.BodyOf(entry), "resource=" + Md5);
        }

        [TestMethod]
        public void GetFileReport_WhenTheServiceReturnsForbidden_ThrowsAccessDenied()
        {
            _server.Respond("POST", "file/report", 403, string.Empty);

            Assert.ThrowsException<AccessDeniedException>(() => _server.CreateClient().GetFileReport(Md5));
        }

        [TestMethod]
        public void GetFileReport_WhenTheRateLimitIsReached_ThrowsRateLimit()
        {
            //VirusTotal answers 204 No Content when the request rate limit is exceeded.
            _server.Respond("POST", "file/report", 204, string.Empty);

            Assert.ThrowsException<RateLimitException>(() => _server.CreateClient().GetFileReport(Md5));
        }

        [TestMethod]
        public void GetFileReport_WhenTheServiceFails_ThrowsWithTheStatusCode()
        {
            _server.Respond("POST", "file/report", 500, "oops");

            Exception exception = Assert.ThrowsException<Exception>(() => _server.CreateClient().GetFileReport(Md5));

            StringAssert.Contains(exception.Message, "InternalServerError");
        }

        [TestMethod]
        public void GetFileReport_WhenTheResponseIsEmpty_Throws()
        {
            _server.Respond("POST", "file/report", 200, string.Empty);

            Exception exception = Assert.ThrowsException<Exception>(() => _server.CreateClient().GetFileReport(Md5));

            StringAssert.Contains(exception.Message, "no content");
        }

        [TestMethod]
        public void GetFileReport_WithAnInvalidResource_ThrowsWithoutCallingTheService()
        {
            Assert.ThrowsException<InvalidResourceException>(() => _server.CreateClient().GetFileReport("aaaaaaaaaaa"));

            Assert.AreEqual(0, _server.Requests.Count());
        }
    }
}