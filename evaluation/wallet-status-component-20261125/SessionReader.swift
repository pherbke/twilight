import Foundation

// The wallet constructs a StatusListTokenFetcher (and thus a NetworkingService)
// for each status lookup. Keep the command process alive across all reads.
@main
struct SessionReader {
    static func main() async throws {
        guard CommandLine.arguments.count == 2,
              let url = URL(string: CommandLine.arguments[1]),
              url.scheme == "http", url.host == "127.0.0.1" else {
            throw URLError(.badURL)
        }
        let diagnostic = NetworkingService()
        while let command = readLine() {
            let fields = command.split(separator: " ")
            if fields.first == "decode", fields.count == 3,
               let index = Int(fields[1]), let bits = Data(base64Encoded: String(fields[2])) {
                let reader = ReadStatus(bitsPerStatus: .one, byteArray: Array(bits))
                guard let value = await reader.readStatus(at: index) else { throw URLError(.cannotDecodeRawData) }
                print("bit \(value)")
                fflush(stdout)
                continue
            }
            guard command == "wallet" || command == "shared-control" else {
                throw URLError(.badURL)
            }
            let service = command == "wallet" ? NetworkingService() : diagnostic
            let session = service.session
            var request = URLRequest(url: url)
            request.setValue("application/statuslist+jwt", forHTTPHeaderField: "Accept")
            do {
                let (data, response) = try await session.data(for: request)
                guard let http = response as? HTTPURLResponse else {
                    throw URLError(.badServerResponse)
                }
                print("response \(http.statusCode) \(data.base64EncodedString())")
            } catch let error as URLError {
                print("transport-error \(error.errorCode)")
            }
            fflush(stdout)
        }
    }
}
