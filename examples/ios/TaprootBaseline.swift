// Offline BIP86 address control, using BDK Swift. Synthetic signet keys only.
import BitcoinDevKit
import Foundation

func runTaprootBaseline() throws {
    var batches = [UInt64]()
    var singles = [UInt64]()

    for pass in 0...10 {
        let entropy = Data(repeating: UInt8(150 + pass), count: 32)
        let start = DispatchTime.now().uptimeNanoseconds
        let key = DescriptorSecretKey(
            networkKind: .test, mnemonic: try Mnemonic.fromEntropy(entropy: entropy), password: nil
        )
        let wallet = try Wallet(
            descriptor: Descriptor.newBip86(secretKey: key, keychainKind: .external, networkKind: .test),
            changeDescriptor: Descriptor.newBip86(secretKey: key, keychainKind: .internal, networkKind: .test),
            network: .signet, persister: Persister.newInMemory()
        )
        let addresses = (0..<1000).map {
            wallet.peekAddress(keychain: .external, index: UInt32($0)).address.description
        }
        let batch = DispatchTime.now().uptimeNanoseconds - start
        precondition(Set(addresses).count == 1000)
        if pass > 0 { batches.append(batch) }

        for index in 1000...1001 {
            let begin = DispatchTime.now().uptimeNanoseconds
            let address = wallet.peekAddress(keychain: .external, index: UInt32(index)).address.description
            let single = DispatchTime.now().uptimeNanoseconds - begin
            precondition(address.hasPrefix("tb1p") && !addresses.contains(address))
            if pass > 0 { singles.append(single) }
        }
        for (index, address) in addresses.enumerated() {
            let revealed = wallet.revealNextAddress(keychain: .external)
            precondition(revealed.index == UInt32(index) && revealed.address.description == address)
        }
    }

    func medianMilliseconds(_ values: [UInt64]) -> Double {
        let sorted = values.sorted()
        let middle = sorted.count / 2
        return Double(sorted[middle - 1] + sorted[middle]) / 2_000_000
    }
    print("BIP86, 1 address: \(medianMilliseconds(singles)) ms")
    print("BIP86, 1,000 sequential including setup: \(medianMilliseconds(batches)) ms")
}
