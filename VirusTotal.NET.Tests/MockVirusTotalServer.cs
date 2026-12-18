using System;
using System.Collections.Generic;
using System.Linq;
using WireMock.Logging;
using WireMock.RequestBuilders;
using WireMock.ResponseBuilders;
using WireMock.Server;

namespace VirusTotalNET.Tests
{
    /// <summary>
    /// An in-process stand-in for the VirusTotal public API 2.0, built on WireMock.Net. Tests that use it need
    /// no API key and use no VirusTotal quota. The canned responses written against it follow the examples in
    /// the VirusTotal API v2 reference (docs.virustotal.com/v2.0/reference) and have not been compared with live
    /// traffic, so they show how the client builds requests and parses responses, not that the live service still
    /// behaves the same way. Where the reference gives no example (comments/put, the not-present and queued
    /// cases, error bodies) the response shape is an assumption.
    /// </summary>
    internal sealed class MockVirusTotalServer : IDisposable
    {
        public static readonly string ApiKey = new string('a', 64);

        //MD5, SHA1 and SHA256 of the EICAR test virus. See http://www.eicar.org/86-0-Intended-use.html
        public const string EicarMd5 = "44d88612fea8a8f36de82e1278abb02f";
        public const string EicarSha1 = "3395856ce81f2b7382dee72602f798b642f14140";
        public const string EicarSha256 = "275a021bbfb6489e54d471899f7db9d1663fc695ec2fe2a2c4538aabf651fd0f";

        private readonly WireMockServer _server = WireMockServer.Start();

        public IEnumerable<ILogEntry> Requests
        {
            get { return _server.LogEntries.ToList(); }
        }

        /// <summary>Creates a client that talks to this server over plain HTTP.</summary>
        public VirusTotal CreateClient()
        {
            return new VirusTotal(ApiKey) { ApiUrl = _server.Url + "/vtapi/v2/" };
        }

        /// <summary>Removes every mapping and every recorded request.</summary>
        public void Reset()
        {
            _server.Reset();
        }

        /// <summary>
        /// Answers requests to the given API path (for example <c>file/report</c>). A response with no body
        /// is sent with no content type, as the service does for 204 No Content.
        /// </summary>
        public void Respond(string method, string path, int statusCode, string body)
        {
            IResponseBuilder response = Response.Create().WithStatusCode(statusCode);

            if (!string.IsNullOrEmpty(body))
                response = response.WithHeader("Content-Type", "application/json").WithBody(body);

            _server
                .Given(Request.Create().WithPath("/vtapi/v2/" + path).UsingMethod(method))
                .RespondWith(response);
        }

        /// <summary>The text of the request body (form fields or multipart parts).</summary>
        public static string BodyOf(ILogEntry entry)
        {
            return entry.RequestMessage.Body
                ?? (entry.RequestMessage.BodyData == null ? null : entry.RequestMessage.BodyData.BodyAsString)
                ?? string.Empty;
        }

        public void Dispose()
        {
            _server.Stop();
            _server.Dispose();
        }
    }
}