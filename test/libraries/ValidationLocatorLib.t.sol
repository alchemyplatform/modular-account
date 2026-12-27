// This file is part of Modular Account.
//
// Copyright 2024 Alchemy Insights, Inc.
//
// SPDX-License-Identifier: GPL-3.0-or-later
//
// This program is free software: you can redistribute it and/or modify it under the terms of the GNU General
// Public License as published by the Free Software Foundation, either version 3 of the License, or (at your
// option) any later version.
//
// This program is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without even the
// implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE. See the GNU General Public License for
// more details.
//
// You should have received a copy of the GNU General Public License along with this program. If not, see
// <https://www.gnu.org/licenses/>.

pragma solidity ^0.8.28;

import {Test} from "forge-std/Test.sol";

import {DIRECT_CALL_VALIDATION_ENTITY_ID} from "@erc6900/reference-implementation/helpers/Constants.sol";
import {ModuleEntity, ModuleEntityLib} from "@erc6900/reference-implementation/libraries/ModuleEntityLib.sol";
import {
    ValidationConfig,
    ValidationConfigLib
} from "@erc6900/reference-implementation/libraries/ValidationConfigLib.sol";

import {
    ValidationLocator,
    ValidationLocatorLib,
    ValidationLookupKey
} from "../../src/libraries/ValidationLocatorLib.sol";

contract ValidationLocatorLibTest is Test {
    function test_nonce_regularValidationOptions() public pure {
        uint32 entityId = 0x12345678;
        uint256 deferredNonce = 0x12345678020000000000000000;

        assertEq(ValidationLocatorLib.packNonce(entityId, true, false), 0x12345678010000000000000000);
        assertEq(ValidationLocatorLib.packNonce(entityId, false, true), deferredNonce);

        ValidationLocator locator = ValidationLocatorLib.loadFromNonce(deferredNonce);
        assertFalse(locator.lookupKey().isDirectCallValidation());
        assertEq(locator.lookupKey().entityId(), entityId);
        assertFalse(locator.isGlobal());
        assertTrue(locator.hasDeferredAction());
    }

    function test_nonce_directCallValidationOptions() public pure {
        address caller = 0x1122334455667788990011223344556677889900;
        uint256 globalNonce = 0x1122334455667788990011223344556677889900050000000000000000;

        assertEq(
            ValidationLocatorLib.packNonceDirectCall(caller, false, false),
            0x1122334455667788990011223344556677889900040000000000000000
        );
        assertEq(ValidationLocatorLib.packNonceDirectCall(caller, true, false), globalNonce);

        ValidationLocator locator = ValidationLocatorLib.loadFromNonce(globalNonce);
        assertTrue(locator.lookupKey().isDirectCallValidation());
        assertEq(locator.lookupKey().directCallAddress(), caller);
        assertTrue(locator.isGlobal());
        assertFalse(locator.hasDeferredAction());
    }

    function testFuzz_loadFromNonce_regular(uint32 entityId, bool isGlobal, bool isDeferredAction) public pure {
        uint256 nonce = ValidationLocatorLib.packNonce(entityId, isGlobal, isDeferredAction);

        ValidationLocator result = ValidationLocatorLib.loadFromNonce(nonce);

        ValidationLocator expected = ValidationLocatorLib.pack(entityId, isGlobal, isDeferredAction);

        assertEq(ValidationLocator.unwrap(result), ValidationLocator.unwrap(expected));
    }

    function testFuzz_loadFromNonce_directCall(address directCallValidation, bool isGlobal, bool isDeferredAction)
        public
        pure
    {
        uint256 nonce = ValidationLocatorLib.packNonceDirectCall(directCallValidation, isGlobal, isDeferredAction);

        ValidationLocator result = ValidationLocatorLib.loadFromNonce(nonce);

        ValidationLocator expected =
            ValidationLocatorLib.packDirectCall(directCallValidation, isGlobal, isDeferredAction);

        assertEq(ValidationLocator.unwrap(result), ValidationLocator.unwrap(expected));
    }

    function testFuzz_loadFromSignature_regular(uint32 entityId, bool isGlobal, bytes memory signature)
        public
        view
    {
        bytes memory finalSignature = ValidationLocatorLib.packSignature(entityId, isGlobal, signature);

        (ValidationLocator result, bytes memory remainder) = this.loadFromSignature(finalSignature);

        ValidationLocator expected = ValidationLocatorLib.pack(entityId, isGlobal, false);

        assertEq(ValidationLocator.unwrap(result), ValidationLocator.unwrap(expected));
        assertEq(remainder, signature);
    }

    function testFuzz_packUnpackLookupKey(uint168 id) public pure {
        ValidationLookupKey k = ValidationLookupKey.wrap(id << 8);

        assertEq(uint32(id), ValidationLocatorLib.entityId(k));
    }

    function testFuzz_packUnpackDirectCallAddress(address directCallValidation) public pure {
        ValidationLookupKey k = ValidationLookupKey.wrap(uint168(uint160(directCallValidation)) << 8);

        address expected = ValidationLocatorLib.directCallAddress(k);

        assertEq(expected, directCallValidation);
    }

    function testFuzz_loadFromSignature_directCall(
        address directCallValidation,
        bool isGlobal,
        bool isDeferredAction,
        bytes memory signature
    ) public view {
        bytes memory finalSignature = ValidationLocatorLib.packSignatureDirectCall(
            directCallValidation, isGlobal, isDeferredAction, signature
        );

        (ValidationLocator result, bytes memory remainder) = this.loadFromSignature(finalSignature);

        ValidationLocator expected =
            ValidationLocatorLib.packDirectCall(directCallValidation, isGlobal, isDeferredAction);

        assertEq(ValidationLocator.unwrap(result), ValidationLocator.unwrap(expected));
        assertEq(remainder, signature);
    }

    function testFuzz_validationLookupKey_regular(uint32 entityId, bool isGlobal, bool isDeferredAction)
        public
        pure
    {
        ValidationLocator locator = ValidationLocatorLib.pack(entityId, isGlobal, isDeferredAction);

        ValidationLookupKey result = locator.lookupKey();

        ValidationLookupKey expected = ValidationLocatorLib.pack(entityId, false, false).lookupKey();

        assertEq(ValidationLookupKey.unwrap(result), ValidationLookupKey.unwrap(expected));
    }

    function testFuzz_validationLookupKey_directCall(
        address directCallValidation,
        bool isGlobal,
        bool isDeferredAction
    ) public pure {
        ValidationLocator locator =
            ValidationLocatorLib.packDirectCall(directCallValidation, isGlobal, isDeferredAction);

        ValidationLookupKey result = locator.lookupKey();

        ValidationLookupKey expected =
            ValidationLocatorLib.packDirectCall(directCallValidation, false, false).lookupKey();

        assertEq(ValidationLookupKey.unwrap(result), ValidationLookupKey.unwrap(expected));
    }

    function testFuzz_configToLookupKey(
        ModuleEntity validationEntity,
        bool isGlobal,
        bool isSignatureValidation,
        bool isUserOpValidation
    ) public pure {
        (address module, uint32 entityId) = ModuleEntityLib.unpack(validationEntity);

        ValidationConfig input =
            ValidationConfigLib.pack(validationEntity, isGlobal, isSignatureValidation, isUserOpValidation);

        ValidationLookupKey result = ValidationLocatorLib.configToLookupKey(input);

        ValidationLookupKey expected;

        if (entityId == DIRECT_CALL_VALIDATION_ENTITY_ID) {
            expected = ValidationLocatorLib.packDirectCall(module, false, false).lookupKey();
        } else {
            expected = ValidationLocatorLib.pack(entityId, false, false).lookupKey();
        }

        assertEq(ValidationLookupKey.unwrap(result), ValidationLookupKey.unwrap(expected));
    }

    function testFuzz_moduleEntityToLookupKey(ModuleEntity validationEntity) public pure {
        (address module, uint32 entityId) = ModuleEntityLib.unpack(validationEntity);

        ValidationLookupKey result = ValidationLocatorLib.moduleEntityToLookupKey(validationEntity);

        ValidationLookupKey expected;

        if (entityId == DIRECT_CALL_VALIDATION_ENTITY_ID) {
            expected = ValidationLocatorLib.packDirectCall(module, false, false).lookupKey();
        } else {
            expected = ValidationLocatorLib.pack(entityId, false, false).lookupKey();
        }

        assertEq(ValidationLookupKey.unwrap(result), ValidationLookupKey.unwrap(expected));
    }

    // External function to convert to calldata
    function loadFromSignature(bytes calldata finalSignature)
        external
        pure
        returns (ValidationLocator, bytes memory)
    {
        (ValidationLocator res, bytes calldata remainder) = ValidationLocatorLib.loadFromSignature(finalSignature);
        return (res, remainder);
    }
}
