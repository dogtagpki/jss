/* This Source Code Form is subject to the terms of the Mozilla Public
 * License, v. 2.0. If a copy of the MPL was not distributed with this
 * file, You can obtain one at http://mozilla.org/MPL/2.0/. */

package org.mozilla.jss.tests;

import java.security.KeyPair;

import org.mozilla.jss.CryptoManager;
import org.mozilla.jss.crypto.CryptoToken;
import org.mozilla.jss.crypto.IVParameterSpec;
import org.mozilla.jss.crypto.KeyGenAlgorithm;
import org.mozilla.jss.crypto.KeyGenerator;
import org.mozilla.jss.crypto.KeyPairAlgorithm;
import org.mozilla.jss.crypto.KeyPairGenerator;
import org.mozilla.jss.crypto.KeyWrapAlgorithm;
import org.mozilla.jss.crypto.KeyWrapper;
import org.mozilla.jss.crypto.Policy;
import org.mozilla.jss.crypto.PrivateKey;
import org.mozilla.jss.crypto.SymmetricKey;

/**
 * Checks that a caller can ask for extractable keys explicitly.
 *
 * Strict PKCS #11 tokens create unextractable keys unless the template asks
 * otherwise, so a key that will be wrapped later must be requested as
 * extractable. The internal token used here is permissive, so this test
 * exercises the API and its native code path, not the token's enforcement.
 */
public class ExtractableKeys {

    public static void main(String[] args) throws Exception {
        CryptoManager cm = CryptoManager.getInstance();
        CryptoToken token = cm.getInternalKeyStorageToken();

        KeyGenerator wrapperGen = token.getKeyGenerator(KeyGenAlgorithm.AES);
        wrapperGen.initialize(256);
        wrapperGen.temporaryKeys(true);
        SymmetricKey wrappingKey = wrapperGen.generate();

        byte[] ivBytes = new byte[16];
        IVParameterSpec iv = new IVParameterSpec(ivBytes);

        // A key requested as extractable can be wrapped.
        KeyGenerator kg = token.getKeyGenerator(KeyGenAlgorithm.AES);
        kg.initialize(256);
        kg.temporaryKeys(true);
        kg.extractableKeys(true);
        SymmetricKey extractable = kg.generate();

        KeyWrapper wrapper = token.getKeyWrapper(KeyWrapAlgorithm.AES_CBC_PAD);
        wrapper.initWrap(wrappingKey, iv);
        byte[] wrapped = wrapper.wrap(extractable);
        if (wrapped == null || wrapped.length == 0) {
            throw new Exception("Wrapping an extractable key returned no data");
        }
        System.out.println("Wrapped an extractable symmetric key: " + wrapped.length + " bytes");

        // A private key unwrapped as extractable can be wrapped out again.
        KeyPairGenerator kpg = token.getKeyPairGenerator(KeyPairAlgorithm.RSA);
        kpg.initialize(Policy.RSA_MINIMUM_KEY_SIZE);
        kpg.temporaryPairs(true);
        kpg.extractablePairs(true);
        KeyPair kp = kpg.genKeyPair();
        java.security.PublicKey pub = kp.getPublic();

        wrapper = token.getKeyWrapper(KeyWrapAlgorithm.AES_CBC_PAD);
        wrapper.initWrap(wrappingKey, iv);
        byte[] wrappedPrivate = wrapper.wrap((PrivateKey) kp.getPrivate());

        wrapper = token.getKeyWrapper(KeyWrapAlgorithm.AES_CBC_PAD);
        wrapper.initUnwrap(wrappingKey, iv);
        PrivateKey recovered = wrapper.unwrapTemporaryPrivate(
                wrappedPrivate, PrivateKey.RSA, pub, true);

        wrapper = token.getKeyWrapper(KeyWrapAlgorithm.AES_CBC_PAD);
        wrapper.initWrap(wrappingKey, iv);
        byte[] rewrapped = wrapper.wrap(recovered);
        if (rewrapped == null || rewrapped.length == 0) {
            throw new Exception("Wrapping a recovered private key returned no data");
        }
        System.out.println("Rewrapped a recovered private key: " + rewrapped.length + " bytes");

        System.out.println("ExtractableKeys: all checks passed");
    }
}
