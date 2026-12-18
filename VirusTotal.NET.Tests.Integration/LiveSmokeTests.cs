using System;
using System.Linq;
using System.Threading;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using VirusTotalNET;
using VirusTotalNET.Objects;

namespace UnitTests
{
    /// <summary>
    /// A small set of read-only calls to the live VirusTotal service, to check that the shapes the mocked unit
    /// tests assume still hold. It makes five requests in total (one per test) and waits between them so the
    /// public API limit of 4 requests a minute is not exceeded, so a full run takes about a minute.
    /// It never scans, rescans, or comments, because scans and comments are public on VirusTotal and rescan
    /// needs the Private API.
    ///
    /// Run only these tests (from the repository root) with a personal key set in the VIRUSTOTAL_API_KEY
    /// environment variable:
    /// dotnet test VirusTotal.NET.Tests.Integration --filter TestCategory=Smoke
    /// Without a key every test is reported as inconclusive.
    /// </summary>
    [TestClass]
    [TestCategory("Smoke")]
    public class LiveSmokeTests
    {
        //The public API allows 4 requests a minute, so keep at least 16 seconds between requests.
        private static readonly TimeSpan MinimumGap = TimeSpan.FromSeconds(16);

        private static DateTime _lastRequestUtc = DateTime.MinValue;
        private static VirusTotal _virusTotal;

        //MD5 and SHA256 of the EICAR test file. See http://www.eicar.org/86-0-Intended-use.html
        private const string EicarMd5 = "44d88612fea8a8f36de82e1278abb02f";
        private const string EicarSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

        [TestInitialize]
        public void WaitForTheRateLimit()
        {
            //Get() marks the test inconclusive without a key, before any waiting happens.
            _virusTotal = new VirusTotal(TestApiKey.Get());

            TimeSpan wait = _lastRequestUtc + MinimumGap - DateTime.UtcNow;

            if (wait > TimeSpan.Zero)
                Thread.Sleep(wait);

            _lastRequestUtc = DateTime.UtcNow;
        }

        [TestMethod]
        public void FileReport_ForTheEicarFile_IsPresentWithDetections()
        {
            FileReport report = _virusTotal.GetFileReport(EicarMd5);

            Assert.AreEqual(ReportResponseCode.Present, report.ResponseCode);
            Assert.AreEqual(EicarMd5, report.MD5);
            Assert.AreEqual(EicarSha256, report.SHA256);
            Assert.IsTrue(report.Positives > 0, "EICAR should be detected by at least one engine.");
            Assert.IsTrue(report.Total >= report.Positives);
            Assert.IsTrue(report.Scans.Count > 0);
        }

        [TestMethod]
        public void FileReport_ForAnUnknownHash_IsNotPresent()
        {
            string unknownMd5 = Guid.NewGuid().ToString("N");

            FileReport report = _virusTotal.GetFileReport(unknownMd5);

            Assert.AreEqual(ReportResponseCode.NotPresent, report.ResponseCode);
        }

        [TestMethod]
        public void UrlReport_ForAWellKnownUrl_IsPresent()
        {
            UrlReport report = _virusTotal.GetUrlReport("http://www.google.com/");

            Assert.AreEqual(ReportResponseCode.Present, report.ResponseCode);
            Assert.IsTrue(report.Total > 0);
            Assert.IsTrue(report.Scans.Count > 0);
        }

        [TestMethod]
        public void DomainReport_ForAWellKnownDomain_IsPresent()
        {
            DomainReport report = _virusTotal.GetDomainReport("google.com");

            Assert.AreEqual(ReportResponseCode.Present, report.ResponseCode);
            Assert.IsTrue(report.Resolutions != null && report.Resolutions.Any());
        }

        [TestMethod]
        public void IPReport_ForAWellKnownAddress_IsPresent()
        {
            IPReport report = _virusTotal.GetIPReport("8.8.8.8");

            Assert.AreEqual(IPReportResponseCode.Present, report.ResponseCode);
            Assert.IsTrue(report.ASN > 0);
        }
    }
}