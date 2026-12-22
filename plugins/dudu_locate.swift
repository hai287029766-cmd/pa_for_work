import CoreLocation
import Foundation

final class Locator: NSObject, CLLocationManagerDelegate {
    private let manager = CLLocationManager()
    private var finished = false

    func start() {
        manager.delegate = self
        manager.desiredAccuracy = kCLLocationAccuracyHundredMeters
        let status = manager.authorizationStatus
        if status == .denied || status == .restricted {
            emit(["ok": false, "error": "location_permission_denied"])
            return
        }
        manager.requestLocation()
        DispatchQueue.main.asyncAfter(deadline: .now() + 4.0) {
            if !self.finished {
                self.emit(["ok": false, "error": "location_timeout"])
            }
        }
        RunLoop.main.run()
    }

    func locationManager(_ manager: CLLocationManager, didUpdateLocations locations: [CLLocation]) {
        guard !finished, let loc = locations.last else { return }
        emit([
            "ok": true,
            "lat": loc.coordinate.latitude,
            "lng": loc.coordinate.longitude,
            "accuracy": loc.horizontalAccuracy,
        ])
    }

    func locationManager(_ manager: CLLocationManager, didFailWithError error: Error) {
        guard !finished else { return }
        emit(["ok": false, "error": error.localizedDescription])
    }

    func locationManagerDidChangeAuthorization(_ manager: CLLocationManager) {
        let st = manager.authorizationStatus
        if st == .denied || st == .restricted {
            emit(["ok": false, "error": "location_permission_denied"])
        } else if st == .authorizedAlways {
            manager.requestLocation()
        }
    }

    private func emit(_ obj: [String: Any]) {
        finished = true
        if let data = try? JSONSerialization.data(withJSONObject: obj, options: []),
           let txt = String(data: data, encoding: .utf8) {
            print(txt)
        } else {
            print("{\"ok\":false,\"error\":\"encode_failed\"}")
        }
        fflush(stdout)
        exit(0)
    }
}

Locator().start()
