using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using VirusTotalNET.Exceptions;

namespace VirusTotalNET.Tests
{
    [TestClass]
    public class VirusTotalTests
    {
        private static readonly string ApiKey = new string('a', 64);
        private static readonly string Sha256 = new string('b', 64);

        private static VirusTotal Create()
        {
            return new VirusTotal(ApiKey);
        }

        [TestMethod]
        public void Constructor_WithNullKey_ThrowsArgumentException()
        {
            Assert.ThrowsException<ArgumentException>(() => new VirusTotal(null));
        }

        [TestMethod]
        public void Constructor_WithKeyShorterThan64Characters_ThrowsArgumentException()
        {
            Assert.ThrowsException<ArgumentException>(() => new VirusTotal(new string('a', 63)));
        }

        [TestMethod]
        public void Constructor_SetsTheDocumentedDefaults()
        {
            var virusTotal = Create();

            Assert.IsTrue(virusTotal.UseTLS);
            Assert.IsTrue(virusTotal.RestrictSizeLimits);
            Assert.IsTrue(virusTotal.RestrictNumberOfResources);
            Assert.AreEqual(33553369L, virusTotal.FileSizeLimit);
            Assert.AreEqual("https://www.virustotal.com/vtapi/v2/", virusTotal.ApiUrl);
        }

        [TestMethod]
        public void UseTLS_SetToFalse_SwitchesTheApiUrlToHttp()
        {
            var virusTotal = Create();

            virusTotal.UseTLS = false;

            Assert.AreEqual("http://www.virustotal.com/vtapi/v2/", virusTotal.ApiUrl);
        }

        [TestMethod]
        public void ApiUrl_WithHttpScheme_TurnsTlsOff()
        {
            var virusTotal = Create();

            virusTotal.ApiUrl = "http://example.test/api/";

            Assert.IsFalse(virusTotal.UseTLS);
            Assert.AreEqual("http://example.test/api/", virusTotal.ApiUrl);
        }

        [TestMethod]
        public void ApiUrl_WithoutScheme_DefaultsToHttps()
        {
            var virusTotal = Create();
            virusTotal.UseTLS = false;

            virusTotal.ApiUrl = "example.test/api/";

            Assert.IsTrue(virusTotal.UseTLS);
            Assert.AreEqual("https://example.test/api/", virusTotal.ApiUrl);
        }

        [TestMethod]
        public void GetPublicFileScanLink_WithAHash_ReturnsAnHttpsAnalysisLink()
        {
            Assert.AreEqual("https://www.virustotal.com/file/" + Sha256 + "/analysis/", Create().GetPublicFileScanLink(Sha256));
        }

        [TestMethod]
        public void GetPublicFileScanLink_WithTlsOff_ReturnsAnHttpLink()
        {
            var virusTotal = Create();
            virusTotal.UseTLS = false;

            Assert.AreEqual("http://www.virustotal.com/file/" + Sha256 + "/analysis/", virusTotal.GetPublicFileScanLink(Sha256));
        }

        [TestMethod]
        public void GetPublicFileScanLink_WithAResourceOfTheWrongLength_ThrowsInvalidResource()
        {
            Assert.ThrowsException<InvalidResourceException>(() => Create().GetPublicFileScanLink("abc"));
        }

        [TestMethod]
        public void GetPublicFileScanLink_WithABlankResource_ThrowsArgumentException()
        {
            Assert.ThrowsException<ArgumentException>(() => Create().GetPublicFileScanLink("  "));
        }

        [TestMethod]
        public void RescanFiles_WithNoResources_ThrowsArgumentException()
        {
            Assert.ThrowsException<ArgumentException>(() => Create().RescanFiles(new string[0]));
        }

        [TestMethod]
        public void RescanFiles_WithMoreThan25Resources_ThrowsResourceLimit()
        {
            var resources = Enumerable.Repeat(Sha256, 26).ToList();

            Assert.ThrowsException<ResourceLimitException>(() => Create().RescanFiles(resources));
        }

        [TestMethod]
        public void RescanFiles_WithAnInvalidResource_ThrowsInvalidResource()
        {
            Assert.ThrowsException<InvalidResourceException>(() => Create().RescanFiles(new List<string> { "abc" }));
        }

        [TestMethod]
        public void GetFileReports_WithNoResources_ThrowsArgumentException()
        {
            Assert.ThrowsException<ArgumentException>(() => Create().GetFileReports(new string[0]));
        }

        [TestMethod]
        public void GetDomainReport_WithABlankDomain_ThrowsArgumentException()
        {
            Assert.ThrowsException<ArgumentException>(() => Create().GetDomainReport(" "));
        }

        [TestMethod]
        public void GetIPReport_WithNoAddress_ThrowsArgumentNullException()
        {
            Assert.ThrowsException<ArgumentNullException>(() => Create().GetIPReport((IPAddress)null));
        }

        [TestMethod]
        public void GetIPReport_WithAnIPv6Address_ThrowsArgumentException()
        {
            Assert.ThrowsException<ArgumentException>(() => Create().GetIPReport(IPAddress.IPv6Loopback));
        }
    }
}