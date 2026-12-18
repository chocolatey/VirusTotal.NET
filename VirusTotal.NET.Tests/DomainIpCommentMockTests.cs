using System;
using System.Linq;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using VirusTotalNET.Exceptions;
using VirusTotalNET.Objects;

namespace VirusTotalNET.Tests
{
    /// <summary>
    /// Domain report, IP report and comment tests against <see cref="MockVirusTotalServer"/>. They mirror the
    /// live DomainReportTests and IPReportTests. The live CreateCommentTests are still marked TODO, so the
    /// comment tests here are the only ones for that call.
    /// </summary>
    [TestClass]
    public class DomainIpCommentMockTests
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
        public void GetDomainReport_ForAKnownDomain_ReturnsPresentReport()
        {
            _server.Respond("GET", "domain/report", 200, @"{
                ""response_code"": 1,
                ""verbose_msg"": ""Domain found in dataset"",
                ""subdomains"": [ ""test.example.com"" ],
                ""domain_siblings"": [ ""www.example.com"", ""mail.example.com"" ],
                ""categories"": [ ""search engines"" ],
                ""resolutions"": [ { ""last_resolved"": ""2026-12-01 00:00:00"", ""ip_address"": ""192.0.2.1"" } ],
                ""detected_urls"": [ { ""url"": ""http://example.com/bad"", ""positives"": 3, ""total"": 60, ""scan_date"": ""2026-12-02 00:00:00"" } ]
            }");

            DomainReport report = _server.CreateClient().GetDomainReport("example.com");

            Assert.AreEqual(ReportResponseCode.Present, report.ResponseCode);
            //The documented response has both "subdomains" and "domain_siblings". The library fills Subdomains from
            //"domain_siblings", which looks unintended and is recorded here, not endorsed.
            Assert.AreEqual(2, report.Subdomains.Count);
            Assert.AreEqual("search engines", report.Categories.Single());
            Assert.AreEqual("192.0.2.1", report.Resolutions.Single().IPAddress);
            Assert.AreEqual(3, report.DetectedUrls.Single().Positives);

            var entry = _server.Requests.Single();
            Assert.AreEqual("GET", entry.RequestMessage.Method);
            StringAssert.Contains(entry.RequestMessage.Url, "domain=example.com");
            StringAssert.Contains(entry.RequestMessage.Url, "apikey=" + MockVirusTotalServer.ApiKey);
        }

        [TestMethod]
        public void GetDomainReport_ForAnUnknownDomain_ReturnsNotPresent()
        {
            _server.Respond("GET", "domain/report", 200, @"{ ""response_code"": 0, ""verbose_msg"": ""Domain not found in dataset"" }");

            DomainReport report = _server.CreateClient().GetDomainReport("unknown.example");

            Assert.AreEqual(ReportResponseCode.NotPresent, report.ResponseCode);
        }

        [TestMethod]
        public void GetDomainReport_ForAnInvalidDomain_ReturnsError()
        {
            _server.Respond("GET", "domain/report", 200, @"{ ""response_code"": -1, ""verbose_msg"": ""Invalid domain"" }");

            DomainReport report = _server.CreateClient().GetDomainReport(".");

            Assert.AreEqual(ReportResponseCode.Error, report.ResponseCode);
        }

        [TestMethod]
        public void GetDomainReport_WithoutADomain_ThrowsWithoutCallingTheService()
        {
            Assert.ThrowsException<ArgumentException>(() => _server.CreateClient().GetDomainReport(" "));

            Assert.AreEqual(0, _server.Requests.Count());
        }

        [TestMethod]
        public void GetIPReport_ForAKnownIP_ReturnsPresentReport()
        {
            _server.Respond("GET", "ip-address/report", 200, @"{
                ""response_code"": 1,
                ""verbose_msg"": ""IP address found in dataset"",
                ""asn"": ""64496"",
                ""country"": ""US"",
                ""resolutions"": [ { ""last_resolved"": ""2026-12-01 00:00:00"", ""hostname"": ""host.example.com"" } ]
            }");

            IPReport report = _server.CreateClient().GetIPReport("192.0.2.1");

            Assert.AreEqual(IPReportResponseCode.Present, report.ResponseCode);
            Assert.AreEqual(64496, report.ASN);
            Assert.AreEqual("US", report.Country);
            Assert.AreEqual("host.example.com", report.Resolutions.Single().Hostname);
            StringAssert.Contains(_server.Requests.Single().RequestMessage.Url, "ip=192.0.2.1");
        }

        [TestMethod]
        public void GetIPReport_ForAnIPv6Address_ThrowsWithoutCallingTheService()
        {
            Assert.ThrowsException<ArgumentException>(() => _server.CreateClient().GetIPReport("2001:db8::1"));

            Assert.AreEqual(0, _server.Requests.Count());
        }

        [TestMethod]
        public void CreateComment_PostsTheResourceAndTheComment()
        {
            _server.Respond("POST", "comments/put", 200, @"{ ""response_code"": 1, ""verbose_msg"": ""Your comment was successfully posted"" }");

            ScanResult result = _server.CreateClient().CreateComment(MockVirusTotalServer.EicarSha256, "EICAR test file");

            Assert.AreEqual(ScanResponseCode.Queued, result.ResponseCode);
            string body = MockVirusTotalServer.BodyOf(_server.Requests.Single());
            StringAssert.Contains(body, "resource=" + MockVirusTotalServer.EicarSha256);
            StringAssert.Contains(body, "comment=EICAR");
        }

        [TestMethod]
        public void CreateComment_WithoutAComment_ThrowsWithoutCallingTheService()
        {
            Assert.ThrowsException<ArgumentException>(() => _server.CreateClient().CreateComment(MockVirusTotalServer.EicarSha256, " "));

            Assert.AreEqual(0, _server.Requests.Count());
        }

        [TestMethod]
        public void CreateComment_WithAnInvalidResource_Throws()
        {
            Assert.ThrowsException<InvalidResourceException>(() => _server.CreateClient().CreateComment("short", "a comment"));

            Assert.AreEqual(0, _server.Requests.Count());
        }
    }
}