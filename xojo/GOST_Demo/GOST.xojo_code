#tag Module
Protected Module GOST
	#tag Method, Flags = &h21
		Private Sub Check(rc As Int32, what As String)
		  // Raises a RuntimeException for any libgost error code.
		  If rc = kOK Then Return
		  Var e As New RuntimeException
		  e.ErrorNumber = rc
		  e.Message = "libgost " + what + ": " + ErrorString(rc)
		  Raise e
		End Sub
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function CTR(key As String, iv As String, data As String) As String
		  // GOST R 34.13 CTR mode. The same call encrypts and decrypts.
		  // key: 32 bytes, iv: 8 bytes (never reuse an IV with the same key).
		  Declare Function gost_ctr Lib kLib (key As Ptr, iv As Ptr, inData As Ptr, outData As Ptr, length As UInteger) As Int32
		  RequireSize(key, 32, "key")
		  RequireSize(iv, 8, "iv")
		  Var inMB As MemoryBlock = ToMB(data)
		  Var outMB As New MemoryBlock(Max(data.Bytes, 1))
		  Check(gost_ctr(ToMB(key), ToMB(iv), inMB, outMB, data.Bytes), "ctr")
		  Return FromMB(outMB, data.Bytes)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function ErrorString(code As Int32) As String
		  Declare Function gost_error_string Lib kLib (code As Int32) As CString
		  Var s As String = gost_error_string(code)
		  Return s.DefineEncoding(Encodings.UTF8)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h21
		Private Function FromMB(mb As MemoryBlock, n As Integer) As String
		  If n = 0 Then Return ""
		  Return mb.StringValue(0, n)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Sub GenerateKeyPair(ByRef privateKey As String, ByRef publicKey As String)
		  // GOST R 34.10-2012 key pair on paramSetB.
		  // privateKey: 32 bytes (keep secret); publicKey: 64 bytes (X || Y).
		  Declare Function gost_keygen Lib kLib (curve As Int32, priv As Ptr, pub As Ptr) As Int32
		  Var privMB As New MemoryBlock(32)
		  Var pubMB As New MemoryBlock(64)
		  Check(gost_keygen(kCurveParamSetB, privMB, pubMB), "keygen")
		  privateKey = privMB.StringValue(0, 32)
		  publicKey = pubMB.StringValue(0, 64)
		End Sub
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function HMAC256(key As String, data As String) As String
		  // HMAC_GOSTR3411_2012_256: 32-byte result. Any key length.
		  Declare Function gost_hmac256 Lib kLib (key As Ptr, keyLen As UInteger, data As Ptr, length As UInteger, outData As Ptr) As Int32
		  Var outMB As New MemoryBlock(32)
		  Check(gost_hmac256(ToMB(key), key.Bytes, ToMB(data), data.Bytes, outMB), "hmac256")
		  Return outMB.StringValue(0, 32)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function IsValidPublicKey(publicKey As String) As Boolean
		  Declare Function gost_check_public_key Lib kLib (curve As Int32, pub As Ptr) As Int32
		  If publicKey.Bytes <> 64 Then Return False
		  Return gost_check_public_key(kCurveParamSetB, ToMB(publicKey)) = kOK
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function KDF256(key As String, label As String, seed As String) As String
		  // KDF_GOSTR3411_2012_256: derives a 32-byte key from a 32-byte key.
		  Declare Function gost_kdf256 Lib kLib (key As Ptr, label As Ptr, labelLen As UInteger, seed As Ptr, seedLen As UInteger, outData As Ptr) As Int32
		  RequireSize(key, 32, "key")
		  Var outMB As New MemoryBlock(32)
		  Check(gost_kdf256(ToMB(key), ToMB(label), label.Bytes, ToMB(seed), seed.Bytes, outMB), "kdf256")
		  Return outMB.StringValue(0, 32)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function KuznyechikEncryptBlock(key As String, block As String) As String
		  // Raw block cipher: one 16-byte block, 32-byte key.
		  Declare Function gost_kuz_encrypt_block Lib kLib (key As Ptr, inData As Ptr, outData As Ptr) As Int32
		  RequireSize(key, 32, "key")
		  RequireSize(block, 16, "block")
		  Var outMB As New MemoryBlock(16)
		  Check(gost_kuz_encrypt_block(ToMB(key), ToMB(block), outMB), "kuz_encrypt_block")
		  Return outMB.StringValue(0, 16)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function MAC(key As String, data As String, macLength As Integer = 8) As String
		  // GOST R 34.13 MAC (OMAC/CMAC), macLength 1..16 bytes.
		  Declare Function gost_mac Lib kLib (key As Ptr, msg As Ptr, length As UInteger, mac As Ptr, macLen As UInteger) As Int32
		  RequireSize(key, 32, "key")
		  Var outMB As New MemoryBlock(16)
		  Check(gost_mac(ToMB(key), ToMB(data), data.Bytes, outMB, macLength), "mac")
		  Return outMB.StringValue(0, macLength)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function MGMDecrypt(key As String, nonce As String, aad As String, ciphertext As String, tag As String, ByRef plaintext As String) As Boolean
		  // MGM authenticated decryption. Returns False (and leaves plaintext
		  // empty) if the message, aad, nonce, key or tag is wrong.
		  Declare Function gost_mgm_decrypt Lib kLib (key As Ptr, nonce As Ptr, aad As Ptr, aadLen As UInteger, ct As Ptr, length As UInteger, tag As Ptr, tagLen As UInteger, pt As Ptr) As Int32
		  RequireSize(key, 32, "key")
		  RequireSize(nonce, 16, "nonce")
		  plaintext = ""
		  Var ptMB As New MemoryBlock(Max(ciphertext.Bytes, 1))
		  Var rc As Int32 = gost_mgm_decrypt(ToMB(key), ToMB(nonce), ToMB(aad), aad.Bytes, ToMB(ciphertext), ciphertext.Bytes, ToMB(tag), tag.Bytes, ptMB)
		  If rc = kErrAuth Then Return False
		  Check(rc, "mgm_decrypt")
		  plaintext = FromMB(ptMB, ciphertext.Bytes)
		  Return True
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function MGMEncrypt(key As String, nonce As String, aad As String, plaintext As String, ByRef tag As String, tagLength As Integer = 16) As String
		  // MGM authenticated encryption (RFC 9058). Returns the ciphertext
		  // (same length as plaintext) and sets tag (tagLength bytes, 4..16).
		  // aad is authenticated but not encrypted. Use NewNonce for nonce.
		  Declare Function gost_mgm_encrypt Lib kLib (key As Ptr, nonce As Ptr, aad As Ptr, aadLen As UInteger, pt As Ptr, length As UInteger, ct As Ptr, tag As Ptr, tagLen As UInteger) As Int32
		  RequireSize(key, 32, "key")
		  RequireSize(nonce, 16, "nonce")
		  Var ctMB As New MemoryBlock(Max(plaintext.Bytes, 1))
		  Var tagMB As New MemoryBlock(16)
		  Check(gost_mgm_encrypt(ToMB(key), ToMB(nonce), ToMB(aad), aad.Bytes, ToMB(plaintext), plaintext.Bytes, ctMB, tagMB, tagLength), "mgm_encrypt")
		  tag = tagMB.StringValue(0, tagLength)
		  Return FromMB(ctMB, plaintext.Bytes)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function NewNonce() As String
		  // 16 random bytes with the most significant bit cleared, as MGM requires.
		  Var mb As MemoryBlock = ToMB(RandomBytes(16))
		  mb.UInt8Value(0) = mb.UInt8Value(0) And &h7F
		  Return mb.StringValue(0, 16)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function PublicKeyFromPrivate(privateKey As String) As String
		  Declare Function gost_public_key Lib kLib (curve As Int32, priv As Ptr, pub As Ptr) As Int32
		  RequireSize(privateKey, 32, "private key")
		  Var pubMB As New MemoryBlock(64)
		  Check(gost_public_key(kCurveParamSetB, ToMB(privateKey), pubMB), "public_key")
		  Return pubMB.StringValue(0, 64)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function RandomBytes(count As Integer) As String
		  // Bytes from the operating system's cryptographic RNG.
		  Declare Function gost_random Lib kLib (buf As Ptr, length As UInteger) As Int32
		  If count <= 0 Then Return ""
		  Var mb As New MemoryBlock(count)
		  Check(gost_random(mb, count), "random")
		  Return mb.StringValue(0, count)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h21
		Private Sub RequireSize(data As String, size As Integer, what As String)
		  If data.Bytes <> size Then
		    Var e As New InvalidArgumentException
		    e.Message = "GOST: " + what + " must be " + size.ToString + " bytes (got " + data.Bytes.ToString + ")"
		    Raise e
		  End If
		End Sub
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function RunDemo() As String
		  // Exercises every part of libgost and returns a readable report.
		  // Usage, e.g. in a button's Pressed event:  TextArea1.Text = GOST.RunDemo
		  Var r() As String
		  Try
		    r.Add(Version)
		    r.Add("Self-test (known-answer tests from the standards): " + If(SelfTest, "PASSED", "FAILED"))
		    r.Add("")
		    
		    // --- Kuznyechik, GOST R 34.12-2015 example A.1
		    Var stdKey As String = DecodeHex("8899aabbccddeeff0011223344556677fedcba98765432100123456789abcdef")
		    Var block As String = KuznyechikEncryptBlock(stdKey, DecodeHex("1122334455667700ffeeddccbbaa9988"))
		    r.Add("Kuznyechik block (GOST example): " + ToHex(block))
		    r.Add("  expected:                       7f679d90bebc24305a468d42b9d4edcd")
		    r.Add("")
		    
		    // --- Streebog
		    Var text As String = "Hello from Xojo, encrypted with GOST"
		    r.Add("Message: " + text)
		    r.Add("Streebog-256: " + ToHex(Streebog256(text)))
		    r.Add("Streebog-512: " + ToHex(Streebog512(text)))
		    r.Add("")
		    
		    // --- Two parties generate key pairs (GOST R 34.10-2012, paramSetB)
		    Var alicePriv, alicePub, bobPriv, bobPub As String
		    GenerateKeyPair(alicePriv, alicePub)
		    GenerateKeyPair(bobPriv, bobPub)
		    r.Add("Alice public key: " + ToHex(alicePub))
		    r.Add("Bob public key:   " + ToHex(bobPub))
		    r.Add("")
		    
		    // --- VKO key agreement: both sides derive the same key
		    Var ukm As String = RandomBytes(16)
		    Var kekAlice As String = VKO256(alicePriv, bobPub, ukm)
		    Var kekBob As String = VKO256(bobPriv, alicePub, ukm)
		    r.Add("UKM (sent in the clear): " + ToHex(ukm))
		    r.Add("VKO key, Alice side: " + ToHex(kekAlice))
		    r.Add("VKO key, Bob side:   " + ToHex(kekBob))
		    r.Add("Keys match: " + If(kekAlice = kekBob, "YES", "NO"))
		    r.Add("")
		    
		    // --- Derive a session key, then MGM-encrypt a message Alice -> Bob
		    Var sessionKey As String = KDF256(kekAlice, "meshtastic-demo", ukm)
		    Var nonce As String = NewNonce
		    Var header As String = "from=alice to=bob"
		    Var tag As String
		    Var ct As String = MGMEncrypt(sessionKey, nonce, header, text, tag, 16)
		    r.Add("Session key (KDF256): " + ToHex(sessionKey))
		    r.Add("Nonce:      " + ToHex(nonce))
		    r.Add("Ciphertext: " + ToHex(ct))
		    r.Add("Tag:        " + ToHex(tag))
		    
		    Var bobKey As String = KDF256(kekBob, "meshtastic-demo", ukm)
		    Var decrypted As String
		    If MGMDecrypt(bobKey, nonce, header, ct, tag, decrypted) Then
		      r.Add("Bob decrypts: " + decrypted.DefineEncoding(Encodings.UTF8))
		    Else
		      r.Add("Bob decrypts: AUTHENTICATION FAILED")
		    End If
		    
		    // Tamper with one byte: decryption must fail
		    Var bad As MemoryBlock = ToMB(ct)
		    bad.UInt8Value(0) = bad.UInt8Value(0) Xor 1
		    r.Add("Tampered ciphertext rejected: " + If(Not MGMDecrypt(bobKey, nonce, header, FromMB(bad, ct.Bytes), tag, decrypted), "YES", "NO"))
		    r.Add("")
		    
		    // --- Signatures
		    Var sig As String = SignMessage(alicePriv, text)
		    r.Add("Alice's signature: " + ToHex(sig))
		    r.Add("Valid with Alice's key: " + If(VerifyMessage(alicePub, text, sig), "YES", "NO"))
		    r.Add("Valid with Bob's key:   " + If(VerifyMessage(bobPub, text, sig), "YES", "NO"))
		    r.Add("Valid for altered text: " + If(VerifyMessage(alicePub, text + ".", sig), "YES", "NO"))
		    r.Add("")
		    
		    // --- CTR and MAC (GOST R 34.13)
		    Var iv As String = RandomBytes(8)
		    Var ctrCt As String = CTR(sessionKey, iv, text)
		    r.Add("CTR ciphertext: " + ToHex(ctrCt))
		    r.Add("CTR decrypts back: " + If(CTR(sessionKey, iv, ctrCt) = text, "YES", "NO"))
		    r.Add("MAC (8 bytes): " + ToHex(MAC(sessionKey, text, 8)))
		  Catch e As RuntimeException
		    r.Add("ERROR: " + e.Message)
		  End Try
		  Return String.FromArray(r, EndOfLine)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function SelfTest() As Boolean
		  // Runs the library's known-answer tests. Also a good check that the
		  // dylib was found and loaded.
		  Declare Function gost_selftest Lib kLib () As Int32
		  Return gost_selftest() = kOK
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function SignMessage(privateKey As String, message As String) As String
		  // Streebog-256 of the message, signed with GOST R 34.10-2012.
		  // Returns 64 bytes (S || R). Each call gives a different valid signature.
		  Declare Function gost_sign_message Lib kLib (curve As Int32, priv As Ptr, msg As Ptr, length As UInteger, sig As Ptr) As Int32
		  RequireSize(privateKey, 32, "private key")
		  Var sigMB As New MemoryBlock(64)
		  Check(gost_sign_message(kCurveParamSetB, ToMB(privateKey), ToMB(message), message.Bytes, sigMB), "sign_message")
		  Return sigMB.StringValue(0, 64)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function Streebog256(data As String) As String
		  Declare Function gost_streebog256 Lib kLib (data As Ptr, length As UInteger, outData As Ptr) As Int32
		  Var outMB As New MemoryBlock(32)
		  Check(gost_streebog256(ToMB(data), data.Bytes, outMB), "streebog256")
		  Return outMB.StringValue(0, 32)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function Streebog512(data As String) As String
		  Declare Function gost_streebog512 Lib kLib (data As Ptr, length As UInteger, outData As Ptr) As Int32
		  Var outMB As New MemoryBlock(64)
		  Check(gost_streebog512(ToMB(data), data.Bytes, outMB), "streebog512")
		  Return outMB.StringValue(0, 64)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function ToHex(data As String) As String
		  // Lowercase hexadecimal, no spaces.
		  Return EncodeHex(data).Lowercase
		End Function
	#tag EndMethod

	#tag Method, Flags = &h21
		Private Function ToMB(s As String) As MemoryBlock
		  // Copies a (binary) string into a MemoryBlock for passing as Ptr.
		  // Never returns Nil, so empty strings are safe to pass.
		  Var mb As New MemoryBlock(Max(s.Bytes, 1))
		  If s.Bytes > 0 Then mb.StringValue(0, s.Bytes) = s
		  Return mb
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function VerifyMessage(publicKey As String, message As String, signature As String) As Boolean
		  // True only if signature is a valid GOST R 34.10-2012 signature of
		  // message under publicKey.
		  Declare Function gost_verify_message Lib kLib (curve As Int32, pub As Ptr, msg As Ptr, length As UInteger, sig As Ptr) As Int32
		  If publicKey.Bytes <> 64 Or signature.Bytes <> 64 Then Return False
		  Return gost_verify_message(kCurveParamSetB, ToMB(publicKey), ToMB(message), message.Bytes, ToMB(signature)) = kOK
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function Version() As String
		  Declare Function gost_version_string Lib kLib () As CString
		  Var s As String = gost_version_string()
		  Return s.DefineEncoding(Encodings.UTF8)
		End Function
	#tag EndMethod

	#tag Method, Flags = &h1
		Protected Function VKO256(privateKey As String, peerPublicKey As String, ukm As String) As String
		  // VKO_GOSTR3410_2012_256: shared 32-byte key from my private key, the
		  // peer's public key and a UKM (1..32 bytes, not all zero).
		  Declare Function gost_vko256 Lib kLib (curve As Int32, priv As Ptr, peerPub As Ptr, ukm As Ptr, ukmLen As UInteger, kek As Ptr) As Int32
		  RequireSize(privateKey, 32, "private key")
		  RequireSize(peerPublicKey, 64, "peer public key")
		  Var kekMB As New MemoryBlock(32)
		  Check(gost_vko256(kCurveParamSetB, ToMB(privateKey), ToMB(peerPublicKey), ToMB(ukm), ukm.Bytes, kekMB), "vko256")
		  Return kekMB.StringValue(0, 32)
		End Function
	#tag EndMethod


	#tag Note, Name = About
		Xojo wrapper for libgost (GOST R 34.10/34.11/34.12/34.13, MGM, VKO).
		
		Setup (macOS):
		1. Add a Copy Files build step to the macOS target, after the Build step.
		   Destination: Frameworks Folder. Applies To: Both (debug and release).
		   Add libgost.dylib to it.
		2. Import this module (File > Import... > GOST.xojo_code).
		3. Call GOST.RunDemo, e.g. TextArea1.Text = GOST.RunDemo
		
		All binary values (keys, nonces, digests, signatures) are Xojo Strings
		holding raw bytes; use GOST.ToHex to display them, DecodeHex to enter them.
		Errors raise RuntimeException (ErrorNumber = libgost error code);
		wrong argument sizes raise InvalidArgumentException.
		
		If the app reports that the library cannot be found, check that
		libgost.dylib is inside YourApp.app/Contents/Frameworks/.
	#tag EndNote


	#tag Constant, Name = kCurveParamSetB, Type = Double, Dynamic = False, Default = \"1", Scope = Protected
	#tag EndConstant

	#tag Constant, Name = kErrAuth, Type = Double, Dynamic = False, Default = \"-2", Scope = Protected
	#tag EndConstant

	#tag Constant, Name = kLib, Type = String, Dynamic = False, Default = \"@executable_path/../Frameworks/libgost.dylib", Scope = Private
	#tag EndConstant

	#tag Constant, Name = kOK, Type = Double, Dynamic = False, Default = \"0", Scope = Protected
	#tag EndConstant


End Module
#tag EndModule
