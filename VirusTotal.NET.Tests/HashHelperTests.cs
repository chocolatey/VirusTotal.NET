using System;
using System.IO;
using System.Text;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace VirusTotalNET.Tests
{
    [TestClass]
    public class HashHelperTests
    {
        private const string Md5OfAbc = "900150983cd24fb0d6963f7d28e17f72";
        private const string Sha1OfAbc = "a9993e364706816aba3e25717850c26c9cd0d89d";
        private const string Sha256OfAbc = "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad";

        [TestMethod]
        public void GetMD5_FromString_ReturnsLowerCaseHex()
        {
            Assert.AreEqual(Md5OfAbc, HashHelper.GetMD5("abc"));
        }

        [TestMethod]
        public void GetSHA1_FromString_ReturnsLowerCaseHex()
        {
            Assert.AreEqual(Sha1OfAbc, HashHelper.GetSHA1("abc"));
        }

        [TestMethod]
        public void GetSHA256_FromString_ReturnsLowerCaseHex()
        {
            Assert.AreEqual(Sha256OfAbc, HashHelper.GetSHA256("abc"));
        }

        [TestMethod]
        public void GetSHA256_FromBytes_MatchesTheStringOverload()
        {
            Assert.AreEqual(HashHelper.GetSHA256("abc"), HashHelper.GetSHA256(Encoding.UTF8.GetBytes("abc")));
        }

        [TestMethod]
        public void GetSHA256_FromStream_MatchesTheStringOverload()
        {
            using (var stream = new MemoryStream(Encoding.UTF8.GetBytes("abc")))
            {
                Assert.AreEqual(Sha256OfAbc, HashHelper.GetSHA256(stream));
            }
        }

        [TestMethod]
        public void GetSHA256_FromFile_HashesTheFileContent()
        {
            var path = Path.GetTempFileName();
            try
            {
                File.WriteAllText(path, "abc", new UTF8Encoding(false));

                Assert.AreEqual(Sha256OfAbc, HashHelper.GetSHA256(new FileInfo(path)));
            }
            finally
            {
                File.Delete(path);
            }
        }

        [TestMethod]
        public void GetSHA256_FromMissingFile_ThrowsFileNotFound()
        {
            var missing = new FileInfo(Path.Combine(Path.GetTempPath(), Guid.NewGuid().ToString("N") + ".missing"));

            Assert.ThrowsException<FileNotFoundException>(() => HashHelper.GetSHA256(missing));
        }

        [TestMethod]
        public void GetSHA256_FromEmptyStream_ThrowsArgumentException()
        {
            using (var stream = new MemoryStream())
            {
                Assert.ThrowsException<ArgumentException>(() => HashHelper.GetSHA256(stream));
            }
        }

        [TestMethod]
        public void GetMD5_FromNullStream_ThrowsArgumentException()
        {
            Assert.ThrowsException<ArgumentException>(() => HashHelper.GetMD5((Stream)null));
        }

        [TestMethod]
        public void ByteArrayToHex_PadsEachByteToTwoDigits()
        {
            Assert.AreEqual("000fa0ff", HashHelper.ByteArrayToHex(new byte[] { 0x00, 0x0f, 0xa0, 0xff }));
        }
    }
}