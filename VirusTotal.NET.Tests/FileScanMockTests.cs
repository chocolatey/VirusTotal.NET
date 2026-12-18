using System;
using System.Linq;
using System.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using VirusTotalNET.Exceptions;
using VirusTotalNET.Objects;

namespace VirusTotalNET.Tests
{
    /// <summary>
    /// File scan and rescan tests against <see cref="MockVirusTotalServer"/>. They mirror the live
    /// FileScanTests and FileRescanTests, without uploading files to the service.
    /// </summary>
    [TestClass]
    public class FileScanMockTests
    {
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
        public void ScanFile_ForASmallFile_UploadsItAndReturnsQueued()
        {
            _server.Respond("POST", "file/scan", 200, QueuedScan(Sha256));

            ScanResult result = _server.CreateClient().ScanFile(new byte[] { 1, 2, 3 }, "VirusTotal.NET-Test.txt");

            Assert.AreEqual(ScanResponseCode.Queued, result.ResponseCode);
            Assert.AreEqual(Sha256, result.SHA256);
            Assert.AreEqual(Sha256 + "-1481000000", result.ScanId);
        }

        [TestMethod]
        public void ScanFile_SendsTheApiKeyAndTheFileNameAsMultipartForm()
        {
            _server.Respond("POST", "file/scan", 200, QueuedScan(Sha256));

            _server.CreateClient().ScanFile(new byte[] { 1, 2, 3 }, "VirusTotal.NET-Test.txt");

            var entry = _server.Requests.Single();
            Assert.AreEqual("/vtapi/v2/file/scan", entry.RequestMessage.Path);
            StringAssert.StartsWith(entry.RequestMessage.Headers["Content-Type"].First(), "multipart/form-data");
            StringAssert.Contains(MockVirusTotalServer.BodyOf(entry), MockVirusTotalServer.ApiKey);
            StringAssert.Contains(MockVirusTotalServer.BodyOf(entry), "VirusTotal.NET-Test.txt");
        }

        [TestMethod]
        public void ScanFile_ForAFileOverTheSizeLimit_ThrowsWithoutCallingTheService()
        {
            VirusTotal virusTotal = _server.CreateClient();

            Assert.ThrowsException<SizeLimitException>(() => virusTotal.ScanFile(new byte[virusTotal.FileSizeLimit + 1], "VirusTotal.NET-Test.txt"));

            Assert.AreEqual(0, _server.Requests.Count());
        }

        [TestMethod]
        public void ScanFile_WithAnEmptyFile_Throws()
        {
            Assert.ThrowsException<ArgumentException>(() => _server.CreateClient().ScanFile(new byte[0], "VirusTotal.NET-Test.txt"));
        }

        [TestMethod]
        public void ScanFile_WithoutAFileName_Throws()
        {
            Assert.ThrowsException<ArgumentException>(() => _server.CreateClient().ScanFile(new byte[] { 1 }, " "));
        }

        [TestMethod]
        public void ScanFile_ForALargeFile_FirstAsksForAnUploadUrl()
        {
            //The upload itself goes to the host in the returned URL (the client does not keep its port), so the
            //mock hands out a host that cannot resolve and the test only checks the request for the upload URL.
            _server.Respond("GET", "file/scan/upload_url", 200, @"{ ""upload_url"": ""http://upload.invalid/_ah/upload/abc"" }");

            VirusTotal virusTotal = _server.CreateClient();
            virusTotal.RestrictSizeLimits = false;

            Assert.ThrowsException<WebException>(() => virusTotal.ScanFile(new byte[virusTotal.FileSizeLimit + 1], "VirusTotal.NET-Test.txt"));

            var entry = _server.Requests.Single();
            Assert.AreEqual("GET", entry.RequestMessage.Method);
            Assert.AreEqual("/vtapi/v2/file/scan/upload_url", entry.RequestMessage.Path);
            StringAssert.Contains(entry.RequestMessage.Url, "apikey=" + MockVirusTotalServer.ApiKey);
        }

        [TestMethod]
        public void RescanFile_ForAKnownHash_ReturnsQueued()
        {
            //With a single resource the service answers with one object, with several it answers with a list.
            _server.Respond("POST", "file/rescan", 200, QueuedScan(Sha256));

            ScanResult result = _server.CreateClient().RescanFile(Sha256);

            Assert.AreEqual(ScanResponseCode.Queued, result.ResponseCode);
            StringAssert.Contains(MockVirusTotalServer.BodyOf(_server.Requests.Single()), "resource=" + Sha256);
        }

        [TestMethod]
        public void RescanFile_ForAnUnknownHash_ReturnsError()
        {
            _server.Respond("POST", "file/rescan", 200, @"{ ""response_code"": 0, ""resource"": """ + Sha256 + @""", ""verbose_msg"": ""Resource does not exist in the dataset"" }");

            ScanResult result = _server.CreateClient().RescanFile(Sha256);

            Assert.AreEqual(ScanResponseCode.Error, result.ResponseCode);
        }

        [TestMethod]
        public void RescanFiles_ForSeveralHashes_ReturnsOneResultEach()
        {
            _server.Respond("POST", "file/rescan", 200, "[" + QueuedScan(Sha256) + @", { ""response_code"": 0, ""resource"": """ + MockVirusTotalServer.EicarMd5 + @""" }]");

            var results = _server.CreateClient().RescanFiles(new[] { Sha256, MockVirusTotalServer.EicarMd5 });

            Assert.AreEqual(2, results.Count);
            Assert.AreEqual(ScanResponseCode.Queued, results[0].ResponseCode);
            Assert.AreEqual(ScanResponseCode.Error, results[1].ResponseCode);
        }

        [TestMethod]
        public void RescanFiles_ForMoreThan25Hashes_ThrowsWithoutCallingTheService()
        {
            string[] hashes = Enumerable.Repeat(Sha256, 26).ToArray();

            Assert.ThrowsException<ResourceLimitException>(() => _server.CreateClient().RescanFiles(hashes));

            Assert.AreEqual(0, _server.Requests.Count());
        }

        private static string QueuedScan(string sha256)
        {
            return @"{
                ""response_code"": 1,
                ""verbose_msg"": ""Scan request successfully queued, come back later for the report"",
                ""resource"": """ + sha256 + @""",
                ""scan_id"": """ + sha256 + @"-1481000000"",
                ""permalink"": ""https://www.virustotal.com/file/" + sha256 + @"/analysis/1481000000/"",
                ""sha256"": """ + sha256 + @"""
            }";
        }
    }
}