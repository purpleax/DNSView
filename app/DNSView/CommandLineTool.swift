import AppKit
import Foundation

/// "Install Command-Line Tool": links the engine inside the app into
/// /usr/local/bin, so `dnsview` works in a terminal without the app running.
enum CommandLineTool {
    static let link = "/usr/local/bin/dnsview"

    /// Where the link points now, if it is a link.
    static func currentTarget() -> String? {
        try? FileManager.default.destinationOfSymbolicLink(atPath: link)
    }

    /// A string as an AppleScript literal.
    static func literal(_ s: String) -> String {
        "\"" + s.replacingOccurrences(of: "\\", with: "\\\\").replacingOccurrences(of: "\"", with: "\\\"") + "\""
    }

    /// The script that makes the link. /usr/local/bin belongs to root, so
    /// macOS asks for an administrator password in its own dialog; the app
    /// never sees it.
    static func script(binary: String) -> String {
        "do shell script \"/bin/mkdir -p /usr/local/bin && /bin/ln -sfn \" & quoted form of \(literal(binary)) & \" \(link)\" "
            + "with prompt \"dnsview wants to link its command-line tool into /usr/local/bin.\" with administrator privileges"
    }

    @MainActor
    static func install() {
        guard let binary = EngineProcess.bundledBinary?.path else {
            show("The command-line tool is missing from the app", "Build the app again with “make app”.")
            return
        }
        if currentTarget() == binary {
            show("The command-line tool is already installed", "Type dnsview in a terminal to use it. It points at this copy of the app.")
            return
        }
        let ask = NSAlert()
        ask.messageText = "Install the dnsview command-line tool?"
        var text = "This links \(link) to the engine inside this app, at:\n\(binary)\n\nmacOS will ask for an administrator password, because /usr/local/bin belongs to the system. If you move the app later, install again."
        if FileManager.default.fileExists(atPath: link) || currentTarget() != nil {
            text += "\n\nSomething is already at \(link); it will be replaced."
        }
        ask.informativeText = text
        ask.addButton(withTitle: "Install")
        ask.addButton(withTitle: "Cancel")
        guard ask.runModal() == .alertFirstButtonReturn else { return }

        var error: NSDictionary?
        NSAppleScript(source: script(binary: binary))?.executeAndReturnError(&error)
        if let error {
            // -128 is the user pressing Cancel in the password dialog.
            if (error[NSAppleScript.errorNumber] as? Int) == -128 { return }
            show("The command-line tool was not installed", (error[NSAppleScript.errorMessage] as? String) ?? "macOS did not make the link.")
            return
        }
        show("The command-line tool is installed", "Type dnsview in a terminal to use it. It works without the app running.")
    }

    @MainActor
    private static func show(_ title: String, _ text: String) {
        let alert = NSAlert()
        alert.messageText = title
        alert.informativeText = text
        alert.runModal()
    }
}
