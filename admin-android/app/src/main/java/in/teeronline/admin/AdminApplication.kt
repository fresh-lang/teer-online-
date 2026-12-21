package in.teeronline.admin

import android.app.Application
import com.onesignal.OneSignal

class AdminApplication : Application() {
    override fun onCreate() {
        super.onCreate()
        OneSignal.initWithContext(this, "5c602eb8-04b1-4007-8edf-936fd353fcc1")
    }
}
