package com.securedrop.app

import androidx.compose.ui.window.Window
import androidx.compose.ui.window.application
import com.securedrop.ui.SecureDropApp

fun main() = application {
    Window(onCloseRequest = ::exitApplication, title = "SecureDrop") {
        SecureDropApp()
    }
}
