package eu.kanade.tachiyomi.network.interceptor

import android.content.Context
import android.webkit.JavascriptInterface
import android.webkit.RenderProcessGoneDetail
import android.webkit.WebResourceRequest
import android.webkit.WebResourceResponse
import android.webkit.WebView
import android.webkit.WebViewClient
import android.widget.Toast
import androidx.core.content.ContextCompat
import eu.kanade.tachiyomi.network.AndroidCookieJar
import eu.kanade.tachiyomi.util.system.isOutdated
import eu.kanade.tachiyomi.util.system.toast
import logcat.LogPriority
import okhttp3.HttpUrl
import okhttp3.Interceptor
import okhttp3.Request
import okhttp3.Response
import org.jsoup.Jsoup
import tachiyomi.core.common.i18n.stringResource
import tachiyomi.core.common.util.system.logcat
import tachiyomi.i18n.MR
import java.io.IOException
import java.util.concurrent.ConcurrentHashMap
import java.util.concurrent.CountDownLatch
import java.util.concurrent.locks.ReentrantReadWriteLock
import kotlin.concurrent.read
import kotlin.concurrent.write

class CloudflareInterceptor(
    private val context: Context,
    private val cookieManager: AndroidCookieJar,
    defaultUserAgentProvider: () -> String,
) : WebViewInterceptor(context, defaultUserAgentProvider) {

    private val executor = ContextCompat.getMainExecutor(context)

    // KMK -->
    // Requests to a host share its lock while a challenge is solved under it alone, so concurrent requests wait for
    // one WebView instead of each opening their own
    private val hostLocks = ConcurrentHashMap<String, ReentrantReadWriteLock>()

    // How many times a challenge was solved, or failed, for each host. Only changed under the host's write lock.
    private val solveAttempts = ConcurrentHashMap<String, Int>()

    // Which of a host's attempts was the last for each site it redirects to, as one for another site says nothing about
    // this one's challenge. The same host if it didn't redirect.
    private val lastAttempts = ConcurrentHashMap<Pair<String, String>, Int>()

    private val listenerScript = """
        addEventListener("message", ({data}) => {
            if (data?.source === "cloudflare-challenge") {
                mihon?.postMessage(data.event);
            }
        })
    """.trimIndent()
    // KMK <--

    override fun shouldIntercept(response: Response): Boolean {
        // KMK -->
        // Checking the cf-mitigated header is the official way to detect a Cloudflare challenge:
        // https://developers.cloudflare.com/cloudflare-challenges/challenge-types/challenge-pages/detect-response/
        if (response.header("cf-mitigated").equals("challenge", ignoreCase = true)) return true
        // KMK <--
        // Check if Cloudflare anti-bot is on
        return if (response.code in ERROR_CODES && response.header("Server") in SERVER_CHECK) {
            val document = Jsoup.parse(
                response.peekBody(Long.MAX_VALUE).string(),
                response.request.url.toString(),
            )

            // solve with webview only on captcha, not on geo block
            document.getElementById("challenge-error-title") != null ||
                document.getElementById("challenge-error-text") != null ||
                // KMK -->
                document.title().contains("Just a moment", ignoreCase = true) ||
                document.getElementById("challenge-form") != null ||
                document.getElementById("cf-challenge-running") != null
            // KMK <--
        } else {
            false
        }
    }

    // KMK -->
    override fun intercept(chain: Interceptor.Chain): Response = intercept(chain, isRetry = false)

    private fun intercept(chain: Interceptor.Chain, isRetry: Boolean): Response {
        val request = chain.request()
        val lock = hostLocks.computeIfAbsent(request.url.host) { ReentrantReadWriteLock() }
        val host = request.url.host
        // Only wait here for a solve that is running, and send the request without the lock: a source's interceptor can
        // wait for a request of its own to the same host on another thread, which would never get the write lock while
        // this one held the read lock. Reading the clearance before sending also notices one earned meanwhile outside
        // the lock, by the WebView screen or a request to another subdomain.
        val (clearanceBefore, attempt) = lock.read { clearance(request.url) to solveAttempts[host] }
        val response = chain.proceed(request)
        if (!shouldIntercept(response)) return response
        // The site may have redirected the request and challenged it there. That is where it has to be solved, and where
        // the clearance is stored: one for https isn't even visible from http.
        val challenged = response.request
        val clearance = if (challenged.url.origin() == request.url.origin()) {
            clearanceBefore
        } else {
            response.sentClearance()
        }
        val site = host to challenged.url.host
        var isClearedMeanwhile = false

        // No request is sent while its thread holds this lock, so one made from within another to the same host, like an
        // extension refreshing a token, can't wait on itself
        lock.write {
            // The wait for another request's solve can be long enough for this one to not be needed anymore
            if (chain.call().isCanceled()) {
                response.close()
                throw IOException("Canceled")
            }
            // Another request may have solved the challenge while this one waited
            if (isCleared(challenged.url, clearance)) {
                response.close()
                isClearedMeanwhile = true
            } else {
                // Another request tried to solve it while this one waited and failed, so opening another WebView for
                // the same challenge would only fail again after keeping every request to the host waiting
                if ((lastAttempts[site] ?: 0) > (attempt ?: 0)) {
                    response.close()
                    throw IOException(context.stringResource(MR.strings.information_cloudflare_bypass_failure))
                }
                if (!prepareWebView()) return response
                try {
                    solve(challenged, response, clearance)
                } finally {
                    lastAttempts[site] = solveAttempts.merge(host, 1, Int::plus)!!
                }
            }
        }

        // Solve the challenge after all if the new clearance doesn't work either
        if (isClearedMeanwhile && !isRetry) return intercept(chain, isRetry = true)
        return chain.proceed(request)
    }
    // KMK <--

    override fun intercept(
        chain: Interceptor.Chain,
        request: Request,
        response: Response,
    ): Response {
        // KMK -->
        solve(response.request, response, clearance(response.request.url))
        return chain.proceed(request)
        // KMK <--
    }

    // KMK -->
    private fun clearance(url: HttpUrl): String? {
        return cookieManager.get(url).firstOrNull { it.name == "cf_clearance" }?.value
    }

    /** The clearance this response's request was sent with, which only the request OkHttp sent over the network has. */
    private fun Response.sentClearance(): String? {
        return networkResponse?.request?.header("Cookie").orEmpty()
            .split(";")
            .map { it.trim() }
            .firstOrNull { it.startsWith("cf_clearance=") }
            ?.substringAfter("=")
    }

    private fun isCleared(url: HttpUrl, previousClearance: String?): Boolean {
        val clearance = clearance(url)
        return !clearance.isNullOrBlank() && clearance != previousClearance
    }

    private fun solve(
        request: Request,
        response: Response,
        clearance: String?,
    ) {
        try {
            response.close()
            cookieManager.remove(request.url, COOKIE_NAMES, 0)
            resolveWithWebView(request, clearance)
        }
        // Because OkHttp's enqueue only handles IOExceptions, wrap the exception so that
        // we don't crash the entire app
        catch (e: CloudflareBypassException) {
            throw IOException(context.stringResource(MR.strings.information_cloudflare_bypass_failure), e)
        } catch (e: Exception) {
            // Throwing it cleared the flag, which whoever runs this thread may still check
            if (e is InterruptedException) Thread.currentThread().interrupt()
            throw IOException(e)
        }
    }

    private fun resolveWithWebView(
        originalRequest: Request,
        originalClearance: String?,
    ) {
        // We need to lock this thread until the WebView finds the challenge solution url, because
        // OkHttp doesn't support asynchronous interceptors.
        val latch = CountDownLatch(1)

        var webview: WebView? = null

        var challengeFound = false
        var cloudflareBypassed = false
        var challengeFailed = false
        var isInteractive = false
        var isRenderProcessGone = false

        val origRequestUrl = originalRequest.url.toString()
        // A WebView can only load a page with GET, and loading the url of another method usually reaches an
        // endpoint that answers GET without a challenge to solve. The clearance covers the whole site, so it's
        // earned on the site's root page instead.
        val challengeUrl = if (originalRequest.method == "GET") {
            origRequestUrl
        } else {
            originalRequest.url.newBuilder().encodedPath("/").query(null).fragment(null).build().toString()
        }
        val headers = parseHeaders(originalRequest.headers)
        var hasWebViewFailed = false

        // KMK -->
        // Anything the WebView throws on the main thread, like while it is being updated, would kill the app
        fun executeCatching(block: () -> Unit) = executor.execute {
            try {
                block()
            } catch (e: Throwable) {
                logcat(LogPriority.ERROR, e) { "WebView failed during Cloudflare bypass" }
                hasWebViewFailed = true
                latch.countDown()
            }
        }

        fun onChallengeEvent(event: String) {
            when (event) {
                // The challenge cannot be solved non-interactively, abort.
                "interactiveBegin" -> {
                    isInteractive = true
                    latch.countDown()
                }
                "fail" -> {
                    challengeFailed = true
                    latch.countDown()
                }
            }
        }
        // KMK <--

        executeCatching {
            val createdWebView = createWebView(originalRequest)
            webview = createdWebView

            // KMK -->
            createdWebView.addJavascriptInterface(
                object {
                    @Suppress("unused")
                    @JavascriptInterface
                    fun postMessage(event: String) {
                        // WebView calls this on its JavaBridge thread: handle the event on the main thread, as
                        // the listener script does, so onPageFinished sees what it sets
                        executor.execute { onChallengeEvent(event) }
                    }
                },
                "mihon",
            )
            // KMK <--

            createdWebView.webViewClient = object : WebViewClient() {
                override fun onPageFinished(view: WebView, url: String) {
                    // KMK -->
                    if (!challengeFailed && isCleared(originalRequest.url, originalClearance)) {
                        cloudflareBypassed = true
                        latch.countDown()
                    }
                    // KMK <--

                    if (url == /* KMK --> */ challengeUrl /* KMK <-- */) {
                        if (!challengeFound) {
                            // The first request didn't return the challenge, abort.
                            latch.countDown()
                            // KMK -->
                        } else {
                            view.evaluateJavascript(listenerScript, null)
                        }
                        // KMK <--
                    }
                }

                override fun onReceivedHttpError(
                    view: WebView?,
                    request: WebResourceRequest?,
                    errorResponse: WebResourceResponse?,
                ) {
                    if (request?.isForMainFrame == true) {
                        // KMK -->
                        if (errorResponse?.responseHeaders?.get("cf-mitigated") == "challenge" ||
                            errorResponse?.statusCode in ERROR_CODES
                        ) {
                            // Found the Cloudflare challenge page.
                            challengeFound = true
                        } else {
                            // Unlock thread, the challenge wasn't found.
                            latch.countDown()
                        }
                        // KMK <--
                    }
                }

                // KMK -->
                override fun onRenderProcessGone(view: WebView, detail: RenderProcessGoneDetail): Boolean {
                    // Not handling it kills the app, failing the bypass is enough
                    logcat(LogPriority.ERROR) {
                        "WebView renderer gone during Cloudflare bypass: crashed=${detail.didCrash()}, url=$origRequestUrl"
                    }
                    isRenderProcessGone = true
                    latch.countDown()
                    return true
                }
                // KMK <--
            }

            createdWebView.loadUrl(/* KMK --> */ challengeUrl /* KMK <-- */, headers)
        }

        // KMK -->
        // The WebView has to be destroyed even if this thread is interrupted
        val interruption = try {
            latch.awaitFor30Seconds()
            null
        } catch (e: InterruptedException) {
            e
        }
        // KMK <--

        executeCatching {
            // KMK -->
            // A toast can only be shown from here: it throws on the request's own thread, which has no looper
            if (
                !cloudflareBypassed &&
                !isRenderProcessGone &&
                !hasWebViewFailed &&
                interruption == null &&
                webview?.isOutdated() == true
            ) {
                // Prompt user to update WebView if it seems too outdated
                context.toast(MR.strings.information_webview_outdated, Toast.LENGTH_LONG)
            }
            // KMK <--

            webview?.run {
                // KMK -->
                if (!isRenderProcessGone && !hasWebViewFailed) {
                    removeJavascriptInterface("mihon")
                    stopLoading()
                }
                // KMK <--
            }
        }
        // KMK -->
        // Apart from the block above, so it runs even if that one throws
        executeCatching { webview?.destroy() }

        if (interruption != null) throw interruption
        // KMK <--

        // Throw exception if we failed to bypass Cloudflare
        if (!cloudflareBypassed) {
            // KMK -->
            // The WebView screen may have earned a clearance meanwhile: retry with it rather than remove it
            if (!challengeFailed && isCleared(originalRequest.url, originalClearance)) return
            // KMK <--
            // A clearance from a failed challenge would only be rejected again
            cookieManager.remove(originalRequest.url, COOKIE_NAMES, 0)
            throw CloudflareBypassException(/* KMK --> */ isRejected = isInteractive || challengeFailed /* KMK <-- */)
        }
    }
    // KMK <--
}

// KMK -->
// An origin rule without a port only matches the scheme's default one
private fun HttpUrl.origin(): String {
    return if (port == HttpUrl.defaultPort(scheme)) "$scheme://$host" else "$scheme://$host:$port"
}
// KMK <--

private val ERROR_CODES = listOf(403, 503)
private val SERVER_CHECK = arrayOf("cloudflare-nginx", "cloudflare")
private val COOKIE_NAMES = listOf("cf_clearance")

private class CloudflareBypassException(
    // KMK -->
    /** Whether Cloudflare refused to let the WebView pass on its own, rather than the solve running out of time. */
    val isRejected: Boolean,
    // KMK <--
) : Exception()
