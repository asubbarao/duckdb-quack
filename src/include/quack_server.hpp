#pragma once

#include <condition_variable>
#include <thread>

#include "duckdb/common/atomic.hpp"
#include "duckdb/common/optional_ptr.hpp"
#include "duckdb/common/shared_ptr.hpp"

#include "quack_uri.hpp"

#include "httplib.hpp" // TODO forward declare

namespace duckdb {

class ClientContext;
class QuackMessage;
class Connection;
class MemoryStream;
class QueryResult;
class DatabaseInstance;
class PreparedStatement;
class EncryptionState;

enum class QuackQueryState : uint8_t { IDLE, ACTIVE, FINISHED, CANCELLED };

//! Per-result lifecycle. Only SendQuery and Fetch call BeginExecution, so idle time between
//! valid FETCH requests never consumes the execution budget.
struct QuackResultLimits {
	QuackResultLimits(idx_t result_max_bytes_p, idx_t execution_timeout_seconds_p, idx_t result_lease_seconds_p);

	bool BeginExecution();
	void EndExecution();
	bool ExecutionExpired() const;
	bool LeaseExpired() const;
	bool TryAccountSerializedBytes(idx_t bytes);
	void Touch();
	void Close();
	bool IsOpen() const;
	bool IsExecuting() const;

	const idx_t result_max_bytes;
	const idx_t execution_timeout_seconds;
	const idx_t result_lease_seconds;
	atomic<idx_t> serialized_bytes {0};

private:
	atomic<idx_t> execution_elapsed_us {0};
	atomic<int64_t> execution_started_at_us {0};
	atomic<int64_t> last_activity_at_us {0};
	mutable atomic<bool> execution_expired {false};
	atomic<bool> open {true};
};

struct QuackConnection {
	explicit QuackConnection(string session_id_p);
	~QuackConnection();

	mutex lock;
	//! Lets the watchdog retain a result lifecycle while an active request holds lock in DuckDB.
	mutex result_limits_mutex;
	unique_ptr<Connection> duckdb_connection;
	unique_ptr<QueryResult> duckdb_query_result;
	//! Monotonic counter assigned per FETCH batch — enables order-preserving parallel scans on
	idx_t next_batch_index = 1;
	//! Current result UUID
	hugeint_t result_uuid;
	//! Exhausted, expired, and rejected results are closed permanently.
	bool result_open = false;
	shared_ptr<QuackResultLimits> result_limits;
	string session_id;
	string sql_query;
	QuackQueryState query_state = QuackQueryState::IDLE;
	timestamp_t query_started_at {0};
};

struct QuackConnectionSnapshot {
	string server_id;
	string session_id;
	string sql_query;
	QuackQueryState query_state = QuackQueryState::IDLE;
	timestamp_t query_started_at {0};
};

class QuackServer {
public:
	static constexpr const idx_t QUACK_VERSION = 1;

public:
	explicit QuackServer(ClientContext &context_p, const QuackUri &uri_p, const string &token_p);
	virtual ~QuackServer();

	//! Stop accepting new connections (close the listener socket) without
	//! joining listener threads. Safe to call from a request-handler thread —
	//! does not wait on httplib's task-queue, which would deadlock when the
	//! caller is itself a worker.
	virtual void StopAccepting() {};

	//! Synchronously stop accepting connections and join the listener threads.
	//! Must NOT be called from a worker / request-handler thread; httplib's
	//! listen-loop teardown joins all workers, which would deadlock.
	virtual void Close() {};

	shared_ptr<QuackConnection> GetConnection(const string &connection_id);
	string CreateNewConnection(const string &session_id);
	bool DisconnectConnection(const string &session_id);
	// TODO need something to destroy connections

	string GenerateSessionId();

	//! Generate a fresh CSPRNG-backed 128-bit token, hex-encoded (32 chars).
	static string GenerateRandomToken(DatabaseInstance &db);

	//! Throw InvalidInputException if `token` doesn't meet requirements(currently, length >= 4)
	static void ValidateToken(const string &token);

	//! Look up a quack secret matching `uri` and return its token, or an empty
	//! string when no secret matches. Lets a token be sourced from the secret
	//! manager when the caller didn't supply one explicitly.
	static string TokenFromSecret(ClientContext &context, const QuackUri &uri);

	vector<QuackConnectionSnapshot> GetActiveConnectionSnap();
	//! Runs from a server-owned timer to interrupt active work and reclaim idle results.
	void SweepResultLimits();

	const string &Token() {
		return token;
	}

	const QuackUri &ListenUri() const {
		return uri;
	}

	idx_t ActiveConnectionCount() {
		std::lock_guard<std::mutex> lock(active_connections_mutex);
		return active_connections.size();
	}

protected:
	unique_ptr<QuackMessage> HandleMessage(MemoryStream &read_stream);
	unique_ptr<QuackMessage> HandleMessageInternal(DatabaseInstance &db, QuackMessage &received_message,
	                                               optional_ptr<QuackConnection> connection);

protected:
	std::vector<std::thread> listen_threads;

	weak_ptr<DatabaseInstance> db_ptr;
	mutex active_connections_mutex;
	unordered_map<string, shared_ptr<QuackConnection>> active_connections;

	mutex session_id_rng_mutex;
	shared_ptr<EncryptionState> session_id_rng;

private:
	void StartLifecycleWorker();
	void StopLifecycleWorker();
	void LifecycleWorkerMain();

	QuackUri uri;
	string token;
	mutex lifecycle_worker_mutex;
	std::condition_variable lifecycle_worker_cv;
	bool lifecycle_worker_stop = false;
	std::thread lifecycle_worker;
};

class HttpQuackServer : public QuackServer {
public:
	HttpQuackServer(ClientContext &context_p, const QuackUri &uri_p, const string &token_p);

	void StopAccepting() override;
	void Close() override;

	~HttpQuackServer() override;

private:
	static void ListenThread(HttpQuackServer *server, const string &listen_host, int listen_port);

	unique_ptr<QuackMessage> ReadMessage(MemoryStream &read_stream);

	unique_ptr<duckdb_httplib::Server> server;
	bool is_running = false;
};

} // namespace duckdb
