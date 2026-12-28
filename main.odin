package EzPassMan_Server

import "core:net"
import "core:fmt"
import "core:crypto/noise"
import "core:encoding/endian"
import "core:slice"

import noise_net"../common/noise_networking"
import ss "../common/smallstrings"
import crypto_core "../common/ezpassman_crypto_core"
import sqlite "../common/sqlite3_bindings"
import client "../client"

EzString :: ss.SmallString(255)


parse_request :: proc(data: []u8) -> client.Request {
    user_id, succeeded := ss.from_slice(data[1 : 257], 255)
    auth_token, endian_success := endian.get_u64(data[257 : 257+8], .Little)
    if auth_token != 5 {
        return client.Request{kind = .Error}
    }
    kind: client.RequestType
    switch data[0] {
        case 1: kind = .NewUser
        case 2: kind = .FetchVault
        case 3: kind = .DeleteVault
        case 4: kind = .UpdateVault
        case: kind = .Error
    }
    request := client.Request{
        kind = kind,
        user_id = user_id,
        auth_token = auth_token,
    }

    return request
}

main :: proc() {

    vault_database, open_status := sqlite.open_database("vault_database.db")
    if open_status != .OK {
        panic("Failed to open database")
    }

    {
        sample_vault := crypto_core.make_sample_vault()
        defer crypto_core.destroy_vault(sample_vault)
        vault_blob := slice.bytes_from_ptr(rawptr(sample_vault), size_of(crypto_core.Vault))
        
        sqlite.execute_one_shot(vault_database, "DROP TABLE vaults")
        sqlite.execute_one_shot(vault_database, "CREATE TABLE vaults (user_id TEXT PRIMARY KEY, vault BLOB)")
        insert_test, _ := sqlite.prepare_statement(vault_database, "INSERT INTO vaults (user_id, vault) VALUES (\"test\", ?)")
        vault_bind_status := sqlite.bind_blob(insert_test, vault_blob, 1)
        if vault_bind_status != .OK {
            panic("Couldn't bind sample vault to insert SQL")
        }
        sqlite.step_statement(vault_database, insert_test)
        sqlite.finalize_statement(insert_test)
    }

    new_user_stmt, _ := sqlite.prepare_statement(vault_database, "INSERT INTO vaults (user_id, vault) VALUES (?, ?)")
    read_stmt, _ := sqlite.prepare_statement(vault_database, "SELECT vault FROM vaults WHERE user_id = ?")
    update_stmt, _ := sqlite.prepare_statement(vault_database, "UPDATE vaults SET vault = ? WHERE user_id = ?")
    delete_stmt, _ := sqlite.prepare_statement(vault_database, "DELETE FROM vaults WHERE user_id = ?")

    fmt.println("Starting...")
    server_address, parsed := net.parse_endpoint("127.0.0.1:5000")
    fmt.println("Parsed endpoint...")
    if !parsed {
        panic("PARSING WRONG!!")
    }
    listener, listen_err := net.listen_tcp(server_address)
    fmt.println("Opened listener...")

    server_should_keep_running := true

    for server_should_keep_running {
        free_all(context.temp_allocator)
        socket, peer, status := net.accept_tcp(listener) // Blocks server until connection is available
        connection, connection_status := noise_net.alt_establish_connection(socket, peer)
        fmt.println("connection established")
        request_buffer : [size_of((client.Request))]u8

        request_receipt_status := noise_net.alt_receive_data(&connection, request_buffer[:])
        if request_receipt_status != .ok {
            fmt.println("Status: ", request_receipt_status)
            return
        }
        request := parse_request(request_buffer[:])
        fmt.println("request received")

        switch request.kind {
            case .NewUser: {
                unvalidated_vault := make([]u8, size_of(crypto_core.Vault)+size_of((EzString)))
                vault_recv_status := noise_net.alt_receive_data(&connection, unvalidated_vault)
                if vault_recv_status != .ok {
                    fmt.println("Failed to receive vault from new user")
                    continue
                }
                user_id_raw := unvalidated_vault[:size_of(EzString)]
                user_id, valid := ss.from_slice(user_id_raw, 255)
                if !valid {
                    fmt.println("Received invalid user id in vault prefix on new user request")
                    continue
                }
                if crypto_core.blob_is_valid(unvalidated_vault[size_of(EzString):]) {
                    sqlite.bind_text(new_user_stmt, ss.as_string(&user_id), 1)
                    sqlite.bind_blob(new_user_stmt, unvalidated_vault[size_of(EzString):], 2)
                    sqlite.step_statement(vault_database, new_user_stmt)
                    sqlite.reset_statement(new_user_stmt)
                } else {
                    continue
                }

            }
            case .FetchVault: {
                fmt.println("processing new FetchVault request")
                sqlite.bind_text(read_stmt, ss.as_string(&request.user_id), 1)
                read_step_status := sqlite.step_statement(vault_database, read_stmt)
                if read_step_status != .ROW {
                    continue
                }
                vault_blob, read_status := sqlite.get_column_blob(read_stmt, 1)
                fmt.println("vault blob retreived from SQLITE")
                
                send_status := noise_net.alt_send_data(&connection, vault_blob)
                fmt.println("Vault blob sent")
            }
            case .DeleteVault: {
                panic("DELETE VAULT PATH UNIMPLEMENTED")
            }
            case .UpdateVault: {
                panic("UPDATE VAULT PATH UNIMPLEMENTED")
            }
            case .Error: {
                panic("ERROR ENCOUNTERED")
            }
        }
        
        // connection_status : noise_net.ConnectionStatus = .handshake_pending
        // connection : noise_net.Connection
        // for  {
        //     connection, connection_status = noise_net.establish_connection_step(&hs, socket, server_address)
        //     if connection_status == .handshake_pending {
        //         continue
        //     } else if connection_status == .handshake_complete {
        //         data, nonce, recv_status := noise_net.receive_data(&connection)
        //         fmt.println("Recv status: ", recv_status)
        //         fmt.println("NONCE: ", nonce)
        //         fmt.println(data)
                
        //         fmt.println("SUCCESS!!")
        //         break
        //     } else {
        //         fmt.println(connection_status)
        //         break
        //     }
        // }
    }
        
}