package com.fernanda.adblock

import android.app.Activity
import android.content.Intent
import android.net.VpnService
import android.os.Bundle
import android.widget.Button
import android.widget.LinearLayout
import android.widget.TextView

class MainActivity : Activity() {
    private var running = false
    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)
        val status = TextView(this).apply { text = "Parado" ; textSize = 18f }
        val btn = Button(this).apply { text = "Iniciar bloqueio" }
        btn.setOnClickListener {
            if (!running) {
                val intent = VpnService.prepare(this)
                if (intent != null) startActivityForResult(intent, 100)
                else startVpn()
            } else stopVpn()
        }
        val layout = LinearLayout(this).apply {
            orientation = LinearLayout.VERTICAL
            setPadding(48, 48, 48, 48)
            addView(status); addView(btn)
        }
        setContentView(layout)
        AdBlockVpnService.onState = { r ->
            running = r
            runOnUiThread {
                status.text = if (r) "Ativo - DNS filtrado" else "Parado"
                btn.text = if (r) "Parar bloqueio" else "Iniciar bloqueio"
            }
        }
    }
    override fun onActivityResult(requestCode: Int, resultCode: Int, data: Intent?) {
        super.onActivityResult(requestCode, resultCode, data)
        if (requestCode == 100 && resultCode == RESULT_OK) startVpn()
    }
    private fun startVpn() { startService(Intent(this, AdBlockVpnService::class.java).apply { action = "START" }) }
    private fun stopVpn() { startService(Intent(this, AdBlockVpnService::class.java).apply { action = "STOP" }) }
}
