using System;
using System.Configuration;
using Microsoft.VisualStudio.TestTools.UnitTesting;

namespace UnitTests
{
    /// <summary>
    /// Supplies the VirusTotal API key to the integration tests. These tests call the live
    /// VirusTotal service, so they need a real key: set the VIRUSTOTAL_API_KEY environment
    /// variable, or the ApiKey setting in App.config. Without a valid key the tests are
    /// reported as inconclusive instead of failing.
    /// </summary>
    internal static class TestApiKey
    {
        private const string EnvironmentVariableName = "VIRUSTOTAL_API_KEY";
        private const int RequiredLength = 64;

        public static string Get()
        {
            string apiKey = Environment.GetEnvironmentVariable(EnvironmentVariableName);

            if (string.IsNullOrWhiteSpace(apiKey))
                apiKey = ConfigurationManager.AppSettings["ApiKey"];

            if (string.IsNullOrWhiteSpace(apiKey) || apiKey.Trim().Length < RequiredLength)
                Assert.Inconclusive("No valid VirusTotal API key. Set the " + EnvironmentVariableName + " environment variable to a " + RequiredLength + " character key to run the integration tests.");

            return apiKey.Trim();
        }
    }
}