#pragma once
// SBI HTTP/2 client (TS 29.500 §5.2: SBI uses HTTP/2).
//
// Open5GS NFs (e.g. open5gs-nrfd) run an nghttp2-based SBI server that only
// accepts HTTP/2. For cleartext "http://" URIs it expects h2c with prior
// knowledge (client connection preface "PRI * HTTP/2.0..."). An HTTP/1.1
// request triggers:
//   nghttp2_session_mem_recv() failed (-903:Received bad client magic byte string)
// cpp-httplib only speaks HTTP/1.1, so NRF traffic goes through libcurl here.

#include <curl/curl.h>
#include <spdlog/spdlog.h>
#include <optional>
#include <string>

struct SbiResponse {
    int         status = -1;
    std::string body;
};

class SbiHttp2Client {
public:
    // allow_http1_fallback: for cleartext URIs, if the h2c (prior knowledge)
    // attempt fails at transport level, retry once with HTTP/1.1. Useful for
    // non-Open5GS consumers (e.g. plain webhook servers) that lack HTTP/2.
    explicit SbiHttp2Client(std::string base_uri, long connect_timeout_s = 3, long timeout_s = 10,
                            bool allow_http1_fallback = false)
        : base_(std::move(base_uri)), connect_timeout_(connect_timeout_s), timeout_(timeout_s),
          http1_fallback_(allow_http1_fallback) {
        while (!base_.empty() && base_.back() == '/') base_.pop_back();
        curl_ = curl_easy_init();
    }
    ~SbiHttp2Client() { if (curl_) curl_easy_cleanup(curl_); }
    SbiHttp2Client(const SbiHttp2Client&) = delete;
    SbiHttp2Client& operator=(const SbiHttp2Client&) = delete;

    std::optional<SbiResponse> Put(const std::string& path, const std::string& body, const std::string& ctype) {
        return request("PUT", path, body, ctype);
    }
    std::optional<SbiResponse> Patch(const std::string& path, const std::string& body, const std::string& ctype) {
        return request("PATCH", path, body, ctype);
    }
    std::optional<SbiResponse> Post(const std::string& path, const std::string& body, const std::string& ctype) {
        return request("POST", path, body, ctype);
    }
    std::optional<SbiResponse> Get(const std::string& path) { return request("GET", path, "", ""); }
    std::optional<SbiResponse> Delete(const std::string& path) { return request("DELETE", path, "", ""); }

    // Not thread-safe: use one client per thread (handle is reused to keep the
    // HTTP/2 connection alive between requests, e.g. heartbeats).
    std::optional<SbiResponse> request(const std::string& method, const std::string& path,
                                       const std::string& body, const std::string& ctype) {
        const bool tls = base_.rfind("https://", 0) == 0;
        auto res = perform(method, path, body, ctype, tls ? CURL_HTTP_VERSION_2TLS
                                                          : CURL_HTTP_VERSION_2_PRIOR_KNOWLEDGE);
        if (!res && http1_fallback_ && !tls) {
            spdlog::debug("SBI {} {}{}: h2c failed, retrying with HTTP/1.1", method, base_, path);
            res = perform(method, path, body, ctype, CURL_HTTP_VERSION_1_1);
        }
        return res;
    }

private:
    std::optional<SbiResponse> perform(const std::string& method, const std::string& path,
                                       const std::string& body, const std::string& ctype,
                                       long http_version) {
        if (!curl_) { spdlog::error("SBI client: curl_easy_init failed"); return std::nullopt; }
        curl_easy_reset(curl_);

        const std::string url = base_ + path;
        const bool tls = url.rfind("https://", 0) == 0;
        SbiResponse resp;

        curl_easy_setopt(curl_, CURLOPT_URL, url.c_str());
        curl_easy_setopt(curl_, CURLOPT_HTTP_VERSION, http_version);
        curl_easy_setopt(curl_, CURLOPT_CUSTOMREQUEST, method.c_str());
        curl_easy_setopt(curl_, CURLOPT_CONNECTTIMEOUT, connect_timeout_);
        curl_easy_setopt(curl_, CURLOPT_TIMEOUT, timeout_);
        curl_easy_setopt(curl_, CURLOPT_NOSIGNAL, 1L);
        curl_easy_setopt(curl_, CURLOPT_WRITEFUNCTION, &SbiHttp2Client::writeCb);
        curl_easy_setopt(curl_, CURLOPT_WRITEDATA, &resp.body);
        if (tls) {
            // Matches previous behaviour (enable_server_certificate_verification(false)).
            curl_easy_setopt(curl_, CURLOPT_SSL_VERIFYPEER, 0L);
            curl_easy_setopt(curl_, CURLOPT_SSL_VERIFYHOST, 0L);
        }

        struct curl_slist* headers = nullptr;
        headers = curl_slist_append(headers, "Accept: application/json, application/problem+json");
        if (!body.empty() || method == "PUT" || method == "PATCH" || method == "POST") {
            std::string ct = "Content-Type: " + (ctype.empty() ? std::string("application/json") : ctype);
            headers = curl_slist_append(headers, ct.c_str());
            curl_easy_setopt(curl_, CURLOPT_POSTFIELDS, body.c_str());
            curl_easy_setopt(curl_, CURLOPT_POSTFIELDSIZE, static_cast<long>(body.size()));
        }
        curl_easy_setopt(curl_, CURLOPT_HTTPHEADER, headers);

        CURLcode rc = curl_easy_perform(curl_);
        curl_slist_free_all(headers);
        if (rc != CURLE_OK) {
            spdlog::warn("SBI {} {} failed: {}", method, url, curl_easy_strerror(rc));
            return std::nullopt;
        }
        long code = 0;
        curl_easy_getinfo(curl_, CURLINFO_RESPONSE_CODE, &code);
        resp.status = static_cast<int>(code);
        return resp;
    }

    static size_t writeCb(char* ptr, size_t size, size_t nmemb, void* userdata) {
        static_cast<std::string*>(userdata)->append(ptr, size * nmemb);
        return size * nmemb;
    }

    std::string base_;
    long        connect_timeout_;
    long        timeout_;
    bool        http1_fallback_ = false;
    CURL*       curl_ = nullptr;
};
