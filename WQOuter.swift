//
//  WQOuter.swift
//  JSQ2
//
//  外层「乱码」封装层（和 3105 的 appapi/outer.ts 一一对应）
//
//  请求体:  { "d": base64( iv(16) ‖ ct ‖ mac(32) ) }
//    ct   = AES-256-CBC( outerKey, iv, PKCS7, JSON( 内层 v2 信封 ) )
//    mac  = HMAC-SHA256( outerMacKey, iv ‖ ct )        ← encrypt-then-MAC
//
//  响应体同样是 { "d": ... }，解开后才是 { code, msg, data }。
//
//  密钥来自 SecureBox（outerKey / outerMacKey，各 32 字节 hex），
//  所以换服务端只要改 tools/secrets.json 重新生成，不用动这里。
//  没有配置外层密钥时（老包）这里全部返回 nil，调用方按原来的裸 v2 走。
//

import Foundation
import CommonCrypto

enum WQOuter {

    private static func hexBytes(_ hex: String) -> [UInt8]? {
        let s = hex.trimmingCharacters(in: .whitespacesAndNewlines)
        guard s.count % 2 == 0, !s.isEmpty else { return nil }
        var out = [UInt8]()
        out.reserveCapacity(s.count / 2)
        var idx = s.startIndex
        while idx < s.endIndex {
            let next = s.index(idx, offsetBy: 2)
            guard let b = UInt8(s[idx..<next], radix: 16) else { return nil }
            out.append(b)
            idx = next
        }
        return out
    }

    /// 取外层密钥；任一条缺失或长度不对就认为「没有外层」
    static var keys: (enc: [UInt8], mac: [UInt8])? {
        let encHex = SecureBox.string(.outerKey)
        let macHex = SecureBox.string(.outerMacKey)
        guard encHex.count == 64, macHex.count == 64,
              let enc = hexBytes(encHex), enc.count == 32,
              let mac = hexBytes(macHex), mac.count == 32 else {
            return nil
        }
        return (enc, mac)
    }

    static var available: Bool { keys != nil }

    // MARK: - 原语

    private static func aesCBC(_ op: CCOperation, key: [UInt8], iv: [UInt8], input: [UInt8]) -> [UInt8]? {
        var out = [UInt8](repeating: 0, count: input.count + kCCBlockSizeAES128)
        var moved = 0
        let status = out.withUnsafeMutableBytes { outBuf -> CCCryptorStatus in
            input.withUnsafeBytes { inBuf -> CCCryptorStatus in
                CCCrypt(op,
                        CCAlgorithm(kCCAlgorithmAES),
                        CCOptions(kCCOptionPKCS7Padding),
                        key, key.count,
                        iv,
                        inBuf.baseAddress, input.count,
                        outBuf.baseAddress, outBuf.count,
                        &moved)
            }
        }
        guard status == CCCryptorStatus(kCCSuccess) else { return nil }
        return Array(out.prefix(moved))
    }

    private static func hmacSHA256(key: [UInt8], data: [UInt8]) -> [UInt8] {
        var mac = [UInt8](repeating: 0, count: Int(CC_SHA256_DIGEST_LENGTH))
        var ctx = CCHmacContext()
        CCHmacInit(&ctx, CCHmacAlgorithm(kCCHmacAlgSHA256), key, key.count)
        if !data.isEmpty {
            data.withUnsafeBufferPointer { p in
                CCHmacUpdate(&ctx, p.baseAddress, data.count)
            }
        }
        CCHmacFinal(&ctx, &mac)
        return mac
    }

    // MARK: - 封 / 解

    /// 把内层 v2 信封封成 { "d": "..." }；没有外层密钥时返回 nil
    static func seal(_ inner: [String: Any]) -> [String: Any]? {
        guard let k = keys else { return nil }
        guard let plain = try? JSONSerialization.data(withJSONObject: inner) else { return nil }

        var iv = [UInt8](repeating: 0, count: 16)
        guard SecRandomCopyBytes(kSecRandomDefault, 16, &iv) == errSecSuccess else { return nil }
        guard let ct = aesCBC(CCOperation(kCCEncrypt), key: k.enc, iv: iv, input: [UInt8](plain)) else {
            NSLog("[WQOuter] aes cbc encrypt failed")
            return nil
        }
        let mac = hmacSHA256(key: k.mac, data: iv + ct)
        var all = Data(iv)
        all.append(contentsOf: ct)
        all.append(contentsOf: mac)
        return ["d": all.base64EncodedString()]
    }

    /// 把响应解开；不是外层封装（没有 d 字段）时返回 nil，调用方按裸 v2 处理
    static func open(_ envelope: [String: Any]) -> [String: Any]? {
        guard let d = envelope["d"] as? String,
              let raw = Data(base64Encoded: d),
              raw.count >= 16 + 16 + 32 else {
            return nil
        }
        guard let k = keys else {
            NSLog("[WQOuter] 响应是外层封装，但包里没有 outerKey/outerMacKey")
            return nil
        }
        let bytes = [UInt8](raw)
        let iv = Array(bytes[0..<16])
        let mac = Array(bytes[(bytes.count - 32)...])
        let ct = Array(bytes[16..<(bytes.count - 32)])

        let expect = hmacSHA256(key: k.mac, data: iv + ct)
        guard expect == mac else {
            NSLog("[WQOuter] outer mac mismatch")
            return nil
        }
        guard let plain = aesCBC(CCOperation(kCCDecrypt), key: k.enc, iv: iv, input: ct),
              let obj = try? JSONSerialization.jsonObject(with: Data(plain)) as? [String: Any] else {
            NSLog("[WQOuter] outer decrypt failed")
            return nil
        }
        return obj
    }
}
