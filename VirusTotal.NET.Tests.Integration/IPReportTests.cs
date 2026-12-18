using System.Configuration;
using Microsoft.VisualStudio.TestTools.UnitTesting;
using VirusTotalNET;
using VirusTotalNET.Objects;

namespace UnitTests
{
    [TestClass]
    public class IPReportTests
    {
        private static VirusTotal _virusTotal;

        [ClassInitialize]
        public static void Initialize(TestContext context)
        {
            _virusTotal = new VirusTotal(TestApiKey.Get());
        }

        [TestInitialize]
        public void WaitForTheRateLimit()
        {
            RateLimit.Wait();
        }

        [TestMethod]
        public void GetIPReportKnownIP()
        {
            IPReport report = _virusTotal.GetIPReport("8.8.8.8"); //Google DNS
            Assert.AreEqual(IPReportResponseCode.Present, report.ResponseCode);
        }
    }
}
