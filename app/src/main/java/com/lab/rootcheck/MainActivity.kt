package com.lab.rootcheck

import androidx.appcompat.app.AppCompatActivity
import android.os.Bundle
import android.util.Log
import com.lab.rootcheck.databinding.ActivityMainBinding

class MainActivity : AppCompatActivity() {

    private lateinit var binding: ActivityMainBinding

    override fun onCreate(savedInstanceState: Bundle?) {
        super.onCreate(savedInstanceState)

        binding = ActivityMainBinding.inflate(layoutInflater)
        setContentView(binding.root)

        val findings = RootDetector.check()
        Log.d("RootCheckLab", "Hallazgos: $findings")

        if (findings.isNotEmpty()) {
            // Entorno comprometido: no guardamos secretos y avisamos
            binding.sampleText.text = "⚠ Entorno no seguro\n" +
                    findings.joinToString("\n") { "• ${it.label}" }
            return
        }

        // Simulamos un login: la app guarda un token de sesión
        getSharedPreferences("session", MODE_PRIVATE).edit()
            .putString("auth_token", "demo-token-8f3a2c91")
            .apply()

        binding.sampleText.text = "Sesión iniciada\nSaldo: 1.250,00 €"
    }

    /**
     * A native method that is implemented by the 'rootcheck' native library,
     * which is packaged with this application.
     */
    external fun stringFromJNI(): String

    companion object {
        // Used to load the 'rootcheck' library on application startup.
        init {
            System.loadLibrary("rootcheck")
        }
    }
}