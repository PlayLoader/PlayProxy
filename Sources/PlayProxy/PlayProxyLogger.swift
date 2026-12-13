import Foundation

public actor PlayProxyLogger {
    public enum LogLevel: Int, Comparable, Sendable, CustomStringConvertible {
        case debug = 0
        case info = 1
        case warn = 2
        case error = 3

        public static func < (lhs: Self, rhs: Self) -> Bool {
            lhs.rawValue < rhs.rawValue
        }

        public var description: String {
            switch self {
            case .debug: "DEBUG"
            case .info: "INFO"
            case .warn: "WARN"
            case .error: "ERROR"
            }
        }
    }

    public static let shared = PlayProxyLogger(
        minimumLevel: .warn,
        callback: defaultCallback
    )

    public private(set) var minimumLevel: LogLevel

    private var callback: @Sendable (LogLevel, String) -> Void

    public init(
        minimumLevel: LogLevel,
        callback: @escaping @Sendable (LogLevel, String) -> Void
    ) {
        self.minimumLevel = minimumLevel
        self.callback = callback
    }

    public func setCallback(to callback: @escaping @Sendable (LogLevel, String) -> Void) {
        self.callback = callback
    }

    public func setMinimumLevel(to newLevel: LogLevel) {
        minimumLevel = newLevel
    }

    public func log(_ level: LogLevel, _ message: String) {
        guard level >= minimumLevel else { return }
        callback(level, message)
    }

    private static let defaultCallback: @Sendable (LogLevel, String) -> Void = { level, message in
        print("[\(level)] \(message)")
    }
}
