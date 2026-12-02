package org.openidx.engine

import android.content.Context
import android.net.ConnectivityManager
import android.net.NetworkCapabilities
import android.os.Handler
import android.os.Looper
import io.flutter.embedding.engine.plugins.FlutterPlugin
import io.flutter.plugin.common.MethodCall
import io.flutter.plugin.common.MethodChannel
import io.flutter.plugin.common.MethodChannel.MethodCallHandler
import io.flutter.plugin.common.MethodChannel.Result
import java.util.concurrent.Executors

// `mobile.Mobile` is the Kotlin/Java class produced by
//   gomobile bind -target=android -o engine.aar ./agent/mobile
// Its static methods mirror the package funcs: value-returning funcs return the
// String and throw `java.lang.Exception` on a Go error; error-only funcs return
// void and throw on error. The engine.aar is added as an implementation
// dependency (see build.gradle + README.md).
import mobile.Mobile

class OpenidxEnginePlugin : FlutterPlugin, MethodCallHandler {
  private lateinit var channel: MethodChannel
  private var context: Context? = null

  // Go calls (login, ZitiDial) can block on I/O; keep them off the main thread.
  private val executor = Executors.newSingleThreadExecutor()
  private val main = Handler(Looper.getMainLooper())

  override fun onAttachedToEngine(binding: FlutterPlugin.FlutterPluginBinding) {
    context = binding.applicationContext
    channel = MethodChannel(binding.binaryMessenger, "openidx_engine")
    channel.setMethodCallHandler(this)
  }

  override fun onDetachedFromEngine(binding: FlutterPlugin.FlutterPluginBinding) {
    channel.setMethodCallHandler(null)
    context = null
    executor.shutdown()
  }

  override fun onMethodCall(call: MethodCall, result: Result) {
    executor.execute {
      try {
        val value = dispatch(call)
        main.post { result.success(value) }
      } catch (e: Exception) {
        main.post {
          result.error("engine_error", e.message ?: e.toString(), e.javaClass.name)
        }
      }
    }
  }

  /** Maps a channel method to the gomobile static call. Returns the JSON String
   *  (or null for void methods); throws are surfaced as `result.error`. */
  private fun dispatch(call: MethodCall): Any? {
    return when (call.method) {
      // The sealer is constructed HERE and not passed down from Dart: a key the
      // Dart layer could hold is a key in the app's own heap, which is the thing
      // the Android Keystore exists to avoid. Go calls back into it for every
      // credential it writes.
      "start" -> { Mobile.start(arg(call, "configDir"), AndroidKeystoreSealer()); null }
      "setServer" -> { Mobile.setServer(arg(call, "url")); null }
      "status" -> Mobile.status()
      "login" -> Mobile.login()
      "loginStart" -> Mobile.loginStart()
      "loginFinish" -> Mobile.loginFinish(arg(call, "callbackUrl"))
      "accessToken" -> Mobile.accessToken()
      "deviceState" -> Mobile.deviceState()
      "logout" -> { Mobile.logout(); null }
      "enroll" -> Mobile.enroll(arg(call, "code"))
      "registerPushDevice" -> Mobile.registerPushDevice(arg(call, "deviceToken"), arg(call, "platform"))
      "posture" -> Mobile.posture()
      "doctor" -> Mobile.doctor(arg(call, "lang"))
      "doctorOnNetwork" -> Mobile.doctorOnNetwork(arg(call, "lang"), networkWords())
      "pamList" -> Mobile.pamList()
      "pamConnect" -> Mobile.pamConnect(arg(call, "entryId"))
      "pamRequest" -> { Mobile.pamRequest(arg(call, "entryId"), arg(call, "reason")); null }
      "zitiDial" -> Mobile.zitiDial(arg(call, "service"))
      "zitiClose" -> { Mobile.zitiClose(arg(call, "service")); null }
      "logs" -> Mobile.logs()
      else -> throw IllegalArgumentException("unimplemented method ${call.method}")
    }
  }

  /** The platform's own connectivity report for the active network, as the
   *  words Go reads (doctor.ParsePlatformLink): "offline" with no active
   *  network, "" when it cannot be read (no ACCESS_NETWORK_STATE). */
  private fun networkWords(): String {
    val cm = context?.getSystemService(Context.CONNECTIVITY_SERVICE) as? ConnectivityManager
      ?: return ""
    return try {
      val caps = cm.activeNetwork?.let { cm.getNetworkCapabilities(it) } ?: return "offline"
      listOfNotNull(
        "connected",
        "internet".takeIf { caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_INTERNET) },
        "validated".takeIf { caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_VALIDATED) },
        "captive_portal".takeIf { caps.hasCapability(NetworkCapabilities.NET_CAPABILITY_CAPTIVE_PORTAL) },
      ).joinToString(",")
    } catch (e: SecurityException) {
      ""
    }
  }

  private fun arg(call: MethodCall, key: String): String = call.argument<String>(key) ?: ""
}
