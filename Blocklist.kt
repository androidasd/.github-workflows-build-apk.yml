package com.fernanda.adblock

object Blocklist {
    val domains = setOf(
        "doubleclick.net",
        "googlesyndication.com",
        "googleads.g.doubleclick.net",
        "google-analytics.com",
        "admob.com",
        "ads.google.com",
        "pagead2.googlesyndication.com",
        "adservice.google.com",
        "adservice.google.com.br",
        "facebook.com",
        "graph.facebook.com",
        "ads.facebook.com",
        "unityads.unity3d.com",
        "applovin.com",
        "ads.applovin.com",
        "vungle.com",
        "ironsrc.com",
        "chartboost.com",
        "mopub.com",
        "ads.mopub.com",
        "amazon-adsystem.com",
        "adsystem.com",
        "criteo.com",
        "ads.criteo.com",
        "taboola.com",
        "outbrain.com",
        "doubleclick.com"
    )
    fun isBlocked(host: String): Boolean {
        val h = host.lowercase().trimEnd('.')
        return domains.any { h == it || h.endsWith(".$it") }
    }
}
