using System;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace VirusTotalNET.Tests
{
    [TestClass]
    public class UnixTimeHelperTests
    {
        [TestMethod]
        public void FromUnix_Zero_IsTheUnixEpoch()
        {
            var epoch = new DateTime(1970, 1, 1, 0, 0, 0, DateTimeKind.Utc);

            Assert.AreEqual(epoch, UnixTimeHelper.FromUnix(0).ToUniversalTime());
        }

        [TestMethod]
        public void FromUnix_ReturnsLocalTime()
        {
            Assert.AreEqual(DateTimeKind.Local, UnixTimeHelper.FromUnix(1234567890).Kind);
        }

        [TestMethod]
        public void FromUnix_KnownTimestamp_ReturnsTheExpectedUtcMoment()
        {
            var expected = new DateTime(2009, 2, 13, 23, 31, 30, DateTimeKind.Utc);

            Assert.AreEqual(expected, UnixTimeHelper.FromUnix(1234567890).ToUniversalTime());
        }

        [TestMethod]
        public void FromDateTime_UndoesFromUnix()
        {
            Assert.AreEqual(1234567890d, UnixTimeHelper.FromDateTime(UnixTimeHelper.FromUnix(1234567890)), 0.001d);
        }
    }
}