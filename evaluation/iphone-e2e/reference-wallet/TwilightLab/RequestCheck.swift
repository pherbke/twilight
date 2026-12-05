import Foundation

@main enum RequestCheck {
  static func main() throws {
    let args = CommandLine.arguments
    let config = try JSONDecoder().decode(TwilightSetup.self, from: Data(contentsOf: URL(fileURLWithPath: args[1])))
    let packet = try JSONDecoder().decode(TwilightEnvelope.self, from: Data(contentsOf: URL(fileURLWithPath: args[2])))
    print(try TwilightRequest.build(setup: config, packet: packet).absoluteString)
  }
}
