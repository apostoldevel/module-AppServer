#pragma once

#if defined(WITH_POSTGRESQL) && defined(WITH_SSL)

#include "apostol/http.hpp"
#include "apostol/apostol_module.hpp"
#include "apostol/event_loop.hpp"
#include "apostol/service_token.hpp"
#include "apostol/jwt.hpp"
#include "apostol/oauth_providers.hpp"
#include "apostol/pg.hpp"

#include <chrono>
#include <functional>
#include <memory>
#include <set>
#include <string>
#include <string_view>
#include <vector>

namespace apostol
{

class Application;
struct ResultShaping;

// ─── SignOut ────────────────────────────────────────────────────────────────
//
// One sign-out request. Its answer erases the cookies whatever the outcome, so
// the client has nothing left to repeat it with: the server repeats it itself
// while the step is refused before it was started (the pool's queue is full or
// the wait in it ran out) — once a second, within k_window of the request's
// arrival. A step that may have run is never repeated.
//
// Single-threaded, like everything on the worker's loop.
class SignOut : public std::enable_shared_from_this<SignOut>
{
public:
    static constexpr auto        k_window   = std::chrono::seconds(10);
    static constexpr auto        k_interval = std::chrono::seconds(1);
    static constexpr std::size_t k_limit    = 64;   // waiting at once, per module and worker

    /// The sign-outs of one module that wait for another attempt.
    class Waiting
    {
    public:
        Waiting(EventLoop& loop, Logger& log) : loop_(loop), log_(log) {}
        ~Waiting();
        Waiting(const Waiting&) = delete;
        Waiting& operator=(const Waiting&) = delete;

        /// Answers every waiting sign-out with its refusal and takes no more.
        void stop();

        bool empty() const noexcept { return items_.empty(); }

    private:
        friend class SignOut;
        EventLoop&                         loop_;
        Logger&                            log_;
        std::set<std::shared_ptr<SignOut>> items_;
        bool                               stopped_{false};
    };

    explicit SignOut(std::weak_ptr<Waiting> waiting)
        : waiting_(std::move(waiting)), deadline_(std::chrono::steady_clock::now() + k_window) {}

    /// The step was refused before it was started. True — @p again will run in
    /// k_interval, or @p give_up, which sends the refusal, once the window has
    /// passed; also true when the request has been answered already. False —
    /// no attempt is left: the caller sends the refusal itself.
    bool retry(std::function<void()> again, std::function<void()> give_up);

    /// To be called before an answer is sent: true for the first one only. A
    /// late result of an attempt must not follow the refusal of the deadline.
    bool answer();

    /// True from the first accepted retry() until the answer.
    bool waiting() const noexcept { return static_cast<bool>(give_up_); }

private:
    void release();
    void expire();

    std::weak_ptr<Waiting>                waiting_;
    std::chrono::steady_clock::time_point deadline_;
    std::function<void()>                 give_up_;
    EventLoop::TimerId                    retry_timer_{EventLoop::kInvalidTimer};
    EventLoop::TimerId                    deadline_timer_{EventLoop::kInvalidTimer};
    bool                                  answered_{false};
};

// ─── AppServer ──────────────────────────────────────────────────────────────
//
// Worker module that routes REST requests through auth-aware PostgreSQL
// functions (daemon.fetch, daemon.unauthorized_fetch, etc.).
//
// Unlike PGHTTP (which calls "http.get/post/..." without auth), AppServer
// handles Bearer JWT, Basic auth, Session+Secret headers, and cookie-based
// auth. It is the primary REST API module for Apostol CRM projects.
//
// Mirrors v1 CAppServer from src/modules/Workers/AppServer/.
//
// Open for derivation: a module that keeps this authorisation — check_auth,
// the cookie token refresh — but executes the request elsewhere (a gateway
// forwarding to another process) overrides execute() and nothing else.
//
class AppServer : public ApostolModule
{
public:
    explicit AppServer(Application& app);

    std::string_view name() const override { return "AppServer"; }
    bool enabled() const override { return enabled_; }
    bool check_location(const HttpRequest& req) const override;
    /// Keeps the module's service token for guest routes; a no-op when
    /// guest_routes is empty, and in a derived module (GatewayAPI).
    void heartbeat(std::chrono::system_clock::time_point) override;

    /// Closes the service session the guest routes ran under.
    void on_stop() override;

    /// A sign-out waits for another attempt: the stop gives it its time.
    bool busy() const override { return !sign_outs_->empty(); }

    // ── Payload transform hook ──────────────────────────────────────────────
    //
    // Optional transform applied to the request payload (the JSON body produced
    // by build_payload) before it is dispatched to PostgreSQL. Generic by design
    // — e.g. a transformer that downscales base64 images embedded in the body.
    // Receives the request (for path/headers) and the current payload, and
    // returns the payload to dispatch. Transformers should not throw; if one
    // does, do_fetch maps the failure to HTTP 400.
    using PayloadTransformer =
        std::function<std::string(const HttpRequest&, std::string)>;

    void set_payload_transformer(PayloadTransformer fn)
    {
        payload_transformer_ = std::move(fn);
    }

protected:
    void init_methods() override;

    // ── Auth type ───────────────────────────────────────────────────────────

    enum class AuthType { none, bearer, session, basic_auth };

    // ── What execute() receives once authorisation is settled ──────────────

    struct ExecContext
    {
        // What the call is authorised with. auth.token is the access token in
        // force — after a refresh, the NEW one. On the unauthorised path the
        // schema is none and the token empty. The whole Authorization, not
        // just the token: session_fetch/authorized_fetch need username and
        // password.
        Authorization auth;
        AuthType      auth_type{AuthType::none};
        bool          is_service{false};   // X-Auth-Context: service

        // Set only after daemon.refresh_token succeeded: what the final
        // response must carry as cookies (apply_refresh_cookies). The new
        // access token is auth.token.
        bool          refreshed{false};
        std::string   new_refresh;
        std::string   session_id;

        // Set for a sign-out only (is_sign_out): the answer erases the
        // cookies (finish_cookies), and a step refused before it was started
        // is repeated. An override sends its answers through send_answer().
        std::shared_ptr<SignOut> sign_out;

        // Applied by the base execute() to every answer it sends — the
        // database's result, a failed statement, a refusal — right before
        // it goes out. A derived module that runs the base step under
        // another API shape rewrites status, body and headers here. The
        // second argument is the text the answer was made from: the one
        // value of a one-row result (the database's JSON, an error included)
        // or the error of a failed statement; empty when there is none.
        // The pair of reply_refused(): that one words the refusals this class
        // produces itself, this one any answer of the base execute(), the
        // database's included. Called last, after the cookies are set or
        // cleared. Called from a result callback, after the module may be
        // gone: it must not capture the module. Empty — the answer goes as it is.
        std::function<void(HttpResponse&, std::string_view)> finish;
    };

    // ── Main dispatch ───────────────────────────────────────────────────────
    //
    // Validates shaping parameters, builds the payload, decides authorisation
    // (check_auth) and hands the request to execute(). A derived module with
    // its own method handlers calls this from them.
    void do_fetch(const HttpRequest& req, HttpResponse& resp,
                  std::string_view method);

    // ── Authorization ───────────────────────────────────────────────────────
    //
    //  Returns:  1 = ok (authorized)
    //            0 = no auth (unauthorized path)
    //            2 = expired token + refresh available
    //           -1 = error (resp already set with 401/403)
    int check_auth(const HttpRequest& req, HttpResponse& resp,
                   Authorization& auth, AuthType& auth_type,
                   std::string& refresh_token, bool& is_service);

    // ── The virtual step: execute the request ───────────────────────────────
    //
    // Called from every branch of do_fetch once authorisation is settled — on
    // the refresh branch from inside the daemon.refresh_token callback, with
    // @p req a copy that outlives the handler (connection_ctx preserved). On
    // every other branch @p req is HttpConnection::on_readable's local and dies
    // when the handler returns: copy what an async step needs before taking
    // it. The response is deferred by then: the implementation answers through
    // @p conn, must put finish_cookies() on whatever it sends and send it with
    // send_answer(): a sign-out may have been answered by its deadline.
    //
    // The base implementation is the daemon.*fetch call — daemon.unauthorized_fetch,
    // daemon.fetch, daemon.session_fetch or daemon.authorized_fetch by the context —
    // with the result shaped by process_result. @p shaping is opaque to an
    // override; pass it on or ignore it.
    virtual void execute(const HttpRequest& req, std::shared_ptr<HttpConnection> conn,
                         const ExecContext& ctx, std::string_view method,
                         const std::string& payload, const ResultShaping& shaping);

    // ── How a refusal is worded ─────────────────────────────────────────────
    //
    // Every refusal this class produces itself goes through reply_refused():
    // synchronously from check_auth (the handler's response) and asynchronously
    // from the token-refresh callback (a fresh response sent through the
    // connection, where a derived module could not intercept it otherwise).
    // A module answering another API shape overrides it — problem+json, say —
    // from status and message; the base keeps the v1 bodies exactly.
    struct Refusal
    {
        enum class Kind
        {
            invalid,         // the token could not be verified: signature, audience, issuer, not a token
            expired,         // the token has expired and no refresh is possible here
            refresh_failed,  // no longer produced: an unusable refresh answer is
                             // `internal` (500), this side failing. Kept for
                             // overrides of reply_refused that name it
            database,        // the database refused and its payload (body) says why
            internal,        // this side broke: a failed statement, an unparsable answer
            malformed,       // the client's input cannot be passed on as it is (400)
            queue,           // rejected before dispatch
            forbidden,       // refused before any statement: a cookie request from
                             // an origin that is not allowed (403)
        };
        Kind             kind;
        HttpStatus       status;
        std::string_view error;    // OAuth error code when the refusal is a bearer one
                                   // ("invalid_token") — the base adds the challenge; empty otherwise
        std::string_view message;  // the reason in words
        std::string_view body;     // the database's own answer, verbatim, when the refusal
                                   // is its (an ERR-… payload); empty otherwise
        std::string_view path;     // the request's path — RFC 9457 "instance" for an override
    };

    virtual void reply_refused(HttpResponse& resp, const Refusal& refusal);

    /// Set-Cookie for the tokens of a refresh (no-op unless ctx.refreshed):
    /// access and refresh token under the user or service names, and the
    /// session id for a user context. Static on purpose: a result callback
    /// calls it after the module may be gone, and it needs nothing from it.
    static void apply_refresh_cookies(HttpResponse& resp, const ExecContext& ctx);
    /// What every answer past authorisation carries: a sign-out erases the
    /// credential cookies, anything else gets apply_refresh_cookies().
    static void finish_cookies(HttpResponse& resp, const ExecContext& ctx);

    /// Whether the request ends the caller's session.
    virtual bool is_sign_out(std::string_view method, std::string_view path) const;

    /// Sends @p resp, unless it is a sign-out that has been answered.
    static void send_answer(const std::shared_ptr<HttpConnection>& conn,
                            const ExecContext& ctx, HttpResponse& resp);

    /// For on_stop(): no sign-out is repeated from here on.
    void stop_sign_outs() { sign_outs_->stop(); }

    Logger&                   log_;
    const OAuthProviders&     providers_;

private:
    // ── HTTP method handlers ────────────────────────────────────────────────

    void do_get(const HttpRequest& req, HttpResponse& resp);
    void do_post(const HttpRequest& req, HttpResponse& resp);
    void do_put(const HttpRequest& req, HttpResponse& resp);
    void do_patch(const HttpRequest& req, HttpResponse& resp);
    void do_delete(const HttpRequest& req, HttpResponse& resp);

    // ── Token refresh → execute() ───────────────────────────────────────────

    void token_refresh_and_fetch(const HttpRequest& req, HttpResponse& resp,
                                 const Authorization& auth,
                                 const std::string& refresh_token,
                                 std::string_view method,
                                 const std::string& payload,
                                 bool is_service,
                                 const ResultShaping& shaping);

    // ── Payload building ────────────────────────────────────────────────────

    /// The body as the JSON payload to dispatch (empty for no body). False,
    /// with @p refused set to the reason, for a form that cannot be passed on:
    /// a field holding a NUL or not valid UTF-8.
    static bool build_payload(const HttpRequest& req, std::string& payload,
                              std::string_view& refused);

    /// False, with the 403 already in @p resp, for a request that acts on
    /// cookies from an origin that is not allowed: a mutation by its Origin (or,
    /// without one, Referer), a GET or HEAD marked Sec-Fetch-Site: cross-site
    /// by its Origin alone.
    bool check_origin(const HttpRequest& req, HttpResponse& resp,
                      std::string_view method);

    // ── State ───────────────────────────────────────────────────────────────

    PgPool&                   pool_;

    /// module.AppServer.guest_routes — full request paths (no query string)
    /// that a request WITHOUT credentials may call, executed under the
    /// module's own service token instead of daemon.unauthorized_fetch: the
    /// sign-in screen's registration and recovery calls, which a browser used
    /// to make with a service token it minted itself by client_credentials
    /// instead. A request with credentials is never touched. Default empty.
    std::vector<std::string>  guest_routes_;
    ServiceToken              service_token_;
    // Set by a guest request's result callback when the database refused the
    // service session (401 — it was closed, e.g. by a rate limiter that signs
    // the calling session out); heartbeat() then drops the token and mints a
    // new one. Shared, not a member flag: the callback does not capture the
    // module.
    std::shared_ptr<bool>     guest_session_lost_ = std::make_shared<bool>(false);

    std::shared_ptr<SignOut::Waiting> sign_outs_;

    std::shared_ptr<SignOut> begin_sign_out(std::string_view method, std::string_view path) const;

    /// pool.execute(), quiet; for a sign-out (@p sign_out set) a statement the
    /// queue rejected is submitted again.
    static void submit(PgPool& pool, const std::shared_ptr<SignOut>& sign_out, std::string sql,
                       PgQuery::ResultHandler on_result, PgQuery::ExceptionHandler on_error);

    bool is_guest_route(std::string_view path) const;
    std::vector<std::string>  endpoints_;
    bool                      enabled_;
    PayloadTransformer        payload_transformer_;
};

} // namespace apostol

#endif // defined(WITH_POSTGRESQL) && defined(WITH_SSL)
