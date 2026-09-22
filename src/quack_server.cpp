#include "duckdb/common/encryption_state.hpp"
#include "duckdb/common/render_tree.hpp"
#include "duckdb/common/types/blob.hpp"
#include "duckdb/logging/logger.hpp"
#include "duckdb/main/client_context.hpp"
#include "duckdb/main/connection.hpp"
#include "duckdb/main/database.hpp"
#include "duckdb/main/secret/secret_manager.hpp"
#include "duckdb/parser/parsed_data/create_table_info.hpp"
#include "duckdb/storage/temporary_file_manager.hpp"
#include "duckdb/common/serializer/binary_deserializer.hpp"
#include "duckdb/common/serializer/memory_stream.hpp"

#include "quack_server.hpp"
#include "quack_message.hpp"
#include "quack_log.hpp"
#include "quack_storage.hpp"

namespace duckdb {
namespace {

static int64_t SteadyNowMicros() {
	return std::chrono::duration_cast<std::chrono::microseconds>(std::chrono::steady_clock::now().time_since_epoch())
	    .count();
}

static bool ElapsedAtLeastSeconds(int64_t started_at_us, idx_t elapsed_us, idx_t seconds) {
	if (seconds == 0) {
		return false;
	}
	auto now = SteadyNowMicros();
	auto running_us = now > started_at_us ? NumericCast<idx_t>(now - started_at_us) : 0;
	return elapsed_us + running_us >= seconds * 1000000ULL;
}

static idx_t GetQuackUBigintSetting(DatabaseInstance &db, const string &name, idx_t fallback) {
	Value setting;
	if (!DBConfig::GetConfig(db).TryGetCurrentSetting(name, setting)) {
		return fallback;
	}
	return setting.GetValue<uint64_t>();
}

static idx_t SerializedMessageBytes(const QuackMessage &message) {
	MemoryStream stream;
	message.ToMemoryStream(stream);
	return stream.GetPosition();
}

static bool CloseResult(QuackConnection &connection, const shared_ptr<QuackResultLimits> &expected = nullptr) {
	std::lock_guard<std::mutex> guard(connection.result_limits_mutex);
	if (expected && connection.result_limits != expected) {
		return false;
	}
	if (connection.result_limits) {
		connection.result_limits->Close();
	}
	connection.duckdb_query_result.reset();
	connection.result_limits.reset();
	connection.result_open = false;
	return true;
}

class ExecutionScope {
public:
	explicit ExecutionScope(shared_ptr<QuackResultLimits> limits_p) : limits(std::move(limits_p)) {
		active = limits->BeginExecution();
	}

	~ExecutionScope() {
		if (active) {
			limits->EndExecution();
		}
	}

	bool Active() const {
		return active;
	}

private:
	shared_ptr<QuackResultLimits> limits;
	bool active = false;
};

} // namespace

QuackResultLimits::QuackResultLimits(idx_t result_max_bytes_p, idx_t execution_timeout_seconds_p,
                                     idx_t result_lease_seconds_p)
    : result_max_bytes(result_max_bytes_p), execution_timeout_seconds(execution_timeout_seconds_p),
      result_lease_seconds(result_lease_seconds_p) {
	Touch();
}

bool QuackResultLimits::BeginExecution() {
	if (!IsOpen() || ExecutionExpired()) {
		return false;
	}
	execution_started_at_us.store(SteadyNowMicros(), std::memory_order_release);
	return true;
}

void QuackResultLimits::EndExecution() {
	auto started_at_us = execution_started_at_us.exchange(0, std::memory_order_acq_rel);
	if (started_at_us == 0) {
		return;
	}
	auto now = SteadyNowMicros();
	if (now > started_at_us) {
		execution_elapsed_us.fetch_add(NumericCast<idx_t>(now - started_at_us), std::memory_order_acq_rel);
	}
	ExecutionExpired();
}

bool QuackResultLimits::ExecutionExpired() const {
	if (execution_timeout_seconds == 0) {
		return false;
	}
	if (execution_expired.load(std::memory_order_acquire)) {
		return true;
	}
	auto started_at_us = execution_started_at_us.load(std::memory_order_acquire);
	if (started_at_us != 0 &&
	    ElapsedAtLeastSeconds(started_at_us, execution_elapsed_us.load(std::memory_order_acquire),
	                          execution_timeout_seconds)) {
		execution_expired.store(true, std::memory_order_release);
		return true;
	}
	return execution_elapsed_us.load(std::memory_order_acquire) >= execution_timeout_seconds * 1000000ULL;
}

bool QuackResultLimits::LeaseExpired() const {
	if (result_lease_seconds == 0 || IsExecuting() || !IsOpen()) {
		return false;
	}
	return ElapsedAtLeastSeconds(last_activity_at_us.load(std::memory_order_acquire), 0, result_lease_seconds);
}

bool QuackResultLimits::TryAccountSerializedBytes(idx_t bytes) {
	if (result_max_bytes == 0) {
		return true;
	}
	auto accounted = serialized_bytes.load(std::memory_order_acquire);
	while (true) {
		if (accounted > result_max_bytes || bytes > result_max_bytes - accounted) {
			return false;
		}
		if (serialized_bytes.compare_exchange_weak(accounted, accounted + bytes, std::memory_order_acq_rel,
		                                            std::memory_order_acquire)) {
			return true;
		}
	}
}

void QuackResultLimits::Touch() {
	last_activity_at_us.store(SteadyNowMicros(), std::memory_order_release);
}

void QuackResultLimits::Close() {
	open.store(false, std::memory_order_release);
}

bool QuackResultLimits::IsOpen() const {
	return open.load(std::memory_order_acquire);
}

bool QuackResultLimits::IsExecuting() const {
	return execution_started_at_us.load(std::memory_order_acquire) != 0;
}

QuackConnection::QuackConnection(string session_id_p) : session_id(std::move(session_id_p)) {
}

QuackConnection::~QuackConnection() {
}

void QuackServer::ValidateToken(const string &token) {
	if (token.size() < 4) {
		throw InvalidInputException("Quack server token must be at least 4 characters long");
	}
}

QuackServer::QuackServer(ClientContext &context_p, const QuackUri &uri_p, const string &token_p)
    : db_ptr(context_p.db), uri(uri_p), token(token_p) {
	ValidateToken(token);
	StartLifecycleWorker();
}

string QuackServer::TokenFromSecret(ClientContext &context, const QuackUri &uri) {
	auto &secret_manager = SecretManager::Get(context);
	auto transaction = CatalogTransaction::GetSystemCatalogTransaction(context);
	// Look up by the canonical form: secret scopes are matched as plain string prefixes, so
	// `uri.Uri()` would make the match depend on how the endpoint was spelled.
	auto match = secret_manager.LookupSecret(transaction, uri.CanonicalUri(), "quack");
	if (match.HasMatch()) {
		const auto &kv = dynamic_cast<const KeyValueSecret &>(*match.secret_entry->secret);
		return kv.TryGetValue("token", true).ToString();
	}
	return "";
}

QuackServer::~QuackServer() {
	StopLifecycleWorker();
}

void QuackServer::StartLifecycleWorker() {
	lifecycle_worker = std::thread(&QuackServer::LifecycleWorkerMain, this);
}

void QuackServer::StopLifecycleWorker() {
	{
		std::lock_guard<std::mutex> guard(lifecycle_worker_mutex);
		lifecycle_worker_stop = true;
	}
	lifecycle_worker_cv.notify_all();
	if (lifecycle_worker.joinable()) {
		lifecycle_worker.join();
	}
}

void QuackServer::LifecycleWorkerMain() {
	std::unique_lock<std::mutex> lock(lifecycle_worker_mutex);
	while (!lifecycle_worker_cv.wait_for(lock, std::chrono::milliseconds(100), [this] { return lifecycle_worker_stop; })) {
		lock.unlock();
		try {
			SweepResultLimits();
		} catch (...) {
			// The watchdog must not bring down the host process.
		}
		lock.lock();
	}
}

void QuackServer::SweepResultLimits() {
	vector<shared_ptr<QuackConnection>> connections;
	{
		std::lock_guard<std::mutex> lock(active_connections_mutex);
		connections.reserve(active_connections.size());
		for (auto &entry : active_connections) {
			connections.push_back(entry.second);
		}
	}
	for (auto &connection : connections) {
		shared_ptr<QuackResultLimits> limits;
		{
			std::lock_guard<std::mutex> lock(connection->result_limits_mutex);
			limits = connection->result_limits;
		}
		if (!limits || !limits->IsOpen()) {
			continue;
		}
		if (limits->ExecutionExpired() && limits->IsExecuting()) {
			// The active SendQuery/Fetch owns connection.lock, so interrupt without waiting for it.
			connection->duckdb_connection->Interrupt();
			continue;
		}
		if (limits->LeaseExpired()) {
			std::unique_lock<std::mutex> lock(connection->lock);
			if (limits->LeaseExpired() && CloseResult(*connection, limits)) {
				connection->query_state = QuackQueryState::CANCELLED;
				connection->sql_query = "";
			}
		}
	}
}

vector<QuackConnectionSnapshot> QuackServer::GetActiveConnectionSnap() {
	vector<QuackConnectionSnapshot> result;
	std::lock_guard<std::mutex> lock(active_connections_mutex);
	for (auto &conn_kv : active_connections) {
		auto &conn = conn_kv.second;
		QuackConnectionSnapshot snapshot;
		snapshot.session_id = conn->session_id;
		snapshot.sql_query = conn->sql_query;
		snapshot.query_state = conn->query_state;
		snapshot.query_started_at = conn->query_started_at;
		result.push_back(std::move(snapshot));
	}
	return result;
}

shared_ptr<QuackConnection> QuackServer::GetConnection(const string &connection_id) {
	std::lock_guard<std::mutex> lock(active_connections_mutex);
	auto it = active_connections.find(connection_id);
	if (it != active_connections.end()) {
		return it->second;
	}
	return nullptr;
}

string QuackServer::CreateNewConnection(const string &session_id) {
	std::lock_guard<std::mutex> lock(active_connections_mutex);

	D_ASSERT(active_connections.find(session_id) == active_connections.end());

	auto db = db_ptr.lock();
	if (!db) {
		throw InternalException("Database was closed");
	}
	auto new_connection = make_shared_ptr<QuackConnection>(session_id);
	new_connection->duckdb_connection = make_uniq<Connection>(*db);
	new_connection->duckdb_connection->context->config.enable_progress_bar = false;
	// new_connection->duckdb_connection->context->config.streaming_buffer_size = 10 * 1000000; // 10 MB
	active_connections[session_id] = std::move(new_connection);
	return session_id;
}

bool QuackServer::DisconnectConnection(const string &session_id) {
	std::lock_guard<std::mutex> lock(active_connections_mutex);

	auto entry = active_connections.find(session_id);
	if (entry == active_connections.end()) {
		// unknown client
		return false;
	}
	active_connections.erase(entry);
	return true;
}

static string GetSettingString(DatabaseInstance &db, const string &setting_name) {
	Value setting_val;
	auto &config = DBConfig::GetConfig(db);

	auto lookup_result = config.TryGetCurrentSetting(setting_name, setting_val);
	D_ASSERT(lookup_result);
	D_ASSERT(setting_val.type().id() == LogicalTypeId::VARCHAR);
	auto setting_str = setting_val.GetValue<string>();
	D_ASSERT(!setting_str.empty());
	return setting_str;
}

template <typename... ARGS>
static Value EvaluateAuthQuery(DatabaseInstance &db, const string &sql, ARGS... values) {
	Connection dummy_connection(db);
	auto auth_result = dummy_connection.Query(sql, values...);
	if (!auth_result || auth_result->HasError()) {
		return Value(false);
	}
	auto auth_result_chunk = auth_result->Fetch();
	if (!auth_result_chunk || auth_result_chunk->size() == 0) {
		return Value(false);
	}
	return auth_result_chunk->GetValue(0, 0);
}

static constexpr idx_t kTokenBytes = 16; // 128 bits

static string HexEncode(const data_t *bytes, idx_t n) {
	string result(n * 2, '\0');
	for (idx_t i = 0; i < n; i++) {
		result[2 * i] = Blob::HEX_TABLE[bytes[i] >> 4];
		result[2 * i + 1] = Blob::HEX_TABLE[bytes[i] & 0x0F];
	}
	return result;
}

string QuackServer::GenerateRandomToken(DatabaseInstance &db) {
	auto encryption_util = db.GetEncryptionUtil(false);
	auto metadata =
	    make_uniq<EncryptionStateMetadata>(EncryptionTypes::GCM, kTokenBytes, EncryptionTypes::EncryptionVersion::NONE);
	auto rng = encryption_util->CreateEncryptionState(std::move(metadata));

	data_t bytes[kTokenBytes];
	rng->GenerateRandomData(bytes, kTokenBytes);
	return HexEncode(bytes, kTokenBytes);
}

string QuackServer::GenerateSessionId() {
	{
		std::lock_guard<std::mutex> lock(session_id_rng_mutex);
		if (!session_id_rng) {
			auto db = db_ptr.lock();
			if (!db) {
				throw InternalException("Database was closed");
			}
			auto encryption_util = db->GetEncryptionUtil(false);
			auto metadata = make_uniq<EncryptionStateMetadata>(EncryptionTypes::GCM, kTokenBytes,
			                                                   EncryptionTypes::EncryptionVersion::NONE);
			session_id_rng = encryption_util->CreateEncryptionState(std::move(metadata));
		}
	}

	data_t bytes[kTokenBytes];
	session_id_rng->GenerateRandomData(bytes, kTokenBytes);
	return HexEncode(bytes, kTokenBytes);
}

static string ExtractQuery(QuackMessage &msg) {
	if (msg.Type() == MessageType::PREPARE_REQUEST) {
		return msg.Cast<PrepareRequestMessage>().Query();
	}
	return "";
}

bool ServerSupportsMessage(MessageType type) {
	switch (type) {
	case MessageType::CONNECTION_REQUEST:
	case MessageType::PREPARE_REQUEST:
	case MessageType::FETCH_REQUEST:
	case MessageType::APPEND_REQUEST:
	case MessageType::DISCONNECT_MESSAGE:
		return true;
	default:
		return false;
	}
}

bool MessageRequiresConnection(MessageType type) {
	switch (type) {
	case MessageType::CONNECTION_REQUEST:
		return false;
	default:
		return true;
	}
}

// main switcheroo happens here
unique_ptr<QuackMessage> QuackServer::HandleMessage(MemoryStream &read_stream) {
	auto db = db_ptr.lock();
	if (!db) {
		return make_uniq<ErrorResponse>("Database was closed");
	}
	auto &logger = Logger::Get(*db);
	bool should_log = logger.ShouldLog(QuackLogType::NAME, QuackLogType::LEVEL);

	int64_t start_time = 0;
	if (should_log) {
		start_time = std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now())
		                 .time_since_epoch()
		                 .count();
	}

	// start deserializing the message
	read_stream.Rewind();
	BinaryDeserializer deserializer(read_stream);

	// first read the header
	auto header = QuackMessage::DeserializeHeader(deserializer);

	// validate if the server can handle this type of message - the server cannot handle all message types
	if (!ServerSupportsMessage(header.type)) {
		return make_uniq<ErrorResponse>("Unsupported message type for server");
	}

	// if the message requires it, obtain a connection
	// these are basically all messages aside from connect request
	shared_ptr<QuackConnection> connection;
	if (MessageRequiresConnection(header.type)) {
		connection = GetConnection(header.connection_id);
		if (!connection) {
			return make_uniq<ErrorResponse>("Invalid connection id");
		}
	}

	// now deserialize the actual message
	auto received_message = QuackMessage::DeserializeMessage(deserializer, header);

	// process the message
	auto response = HandleMessageInternal(*db, *received_message, connection);

	if (should_log) {
		int64_t end_time = std::chrono::time_point_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now())
		                       .time_since_epoch()
		                       .count();
		string error;
		if (response->Type() == MessageType::ERROR_RESPONSE) {
			error = response->Cast<ErrorResponse>().ErrorMessage();
		}
		auto msg = QuackLogType::ConstructLogMessage(header.type, header.connection_id, header.client_query_id,
		                                             ExtractQuery(*received_message), "", end_time - start_time,
		                                             response->Type(), error);
		logger.WriteLog(QuackLogType::NAME, QuackLogType::LEVEL, msg);
	}

	return response;
}

static vector<unique_ptr<DataChunkWrapper>> CreateBatch(Allocator &allocator, unique_ptr<QueryResult> &query_result,
                                                        idx_t max_chunks) {
	vector<unique_ptr<DataChunkWrapper>> results;

	while (results.size() < max_chunks) {
		auto result_chunk = query_result->Fetch();
		// error case
		if (!result_chunk && query_result->HasError()) {
			results.clear();
			return results;
		}
		// we are done case
		if (!result_chunk || result_chunk->size() == 0) {
			query_result.reset();
			break;
		}
		results.push_back(make_uniq<DataChunkWrapper>(*result_chunk));
	}
	return results;
}

unique_ptr<QuackMessage> QuackServer::HandleMessageInternal(DatabaseInstance &db, QuackMessage &received_message,
                                                            optional_ptr<QuackConnection> connection_p) {
	switch (received_message.Type()) {
	case MessageType::CONNECTION_REQUEST: {
		auto &connection_request_message = received_message.Cast<ConnectionRequestMessage>();
		if (connection_request_message.MinimumSupportedQuackVersion() > 1ULL) {
			return make_uniq<ErrorResponse>("Unsupported Quack version - server only supports version 1 of quack");
		}
		string session_id = GenerateSessionId();
		auto auth_result = EvaluateAuthQuery(
		    db, StringUtil::Format("SELECT %s(?, ?, ?)", GetSettingString(db, "quack_authentication_function")),
		    Value(session_id), Value(connection_request_message.AuthString()), Value(Token()));

		if (auth_result.IsNull() ||
		    (auth_result.type().id() == LogicalTypeId::BOOLEAN && !auth_result.GetValue<bool>())) {
			return make_uniq<ErrorResponse>("Authentication failed");
		}
		return make_uniq<ConnectionResponseMessage>(CreateNewConnection(session_id));
	}
	case MessageType::DISCONNECT_MESSAGE: {
		auto &connection = *connection_p;
		if (!DisconnectConnection(connection.session_id)) {
			return make_uniq<ErrorResponse>("Connection does not exist / already disconnected");
		}
		return make_uniq<SuccessResponse>();
	}
	case MessageType::PREPARE_REQUEST: {
		auto &prepare_request_message = received_message.Cast<PrepareRequestMessage>();
		auto &connection = *connection_p;

		// TODO do not do this if there is no fun set
		auto auth_result = EvaluateAuthQuery(
		    db, StringUtil::Format("SELECT %s(?, ?)", GetSettingString(db, "quack_authorization_function")),
		    Value(prepare_request_message.ConnectionId()), Value(prepare_request_message.Query()));
		if (auth_result.IsNull() ||
		    (auth_result.type().id() == LogicalTypeId::BOOLEAN && !auth_result.GetValue<bool>())) {
			return make_uniq<ErrorResponse>("Authorization failed");
		}
		auto effective_sql = (auth_result.type().id() == LogicalTypeId::VARCHAR) ? auth_result.GetValue<string>()
		                                                                         : prepare_request_message.Query();

		std::unique_lock<std::mutex> lock(connection.lock);
		CloseResult(connection);
		connection.sql_query = prepare_request_message.Query();
		connection.query_state = QuackQueryState::ACTIVE;
		connection.query_started_at = Timestamp::GetCurrentTimestamp();
		connection.result_uuid = UUID::GenerateRandomUUID();
		connection.result_open = true;
		shared_ptr<QuackResultLimits> limits = make_shared_ptr<QuackResultLimits>(
		    GetQuackUBigintSetting(db, "quack_result_max_bytes", 8ULL * 1024ULL * 1024ULL),
		    GetQuackUBigintSetting(db, "quack_execution_timeout", 30),
		    GetQuackUBigintSetting(db, "quack_result_lease", 300));
		{
			std::lock_guard<std::mutex> guard(connection.result_limits_mutex);
			connection.result_limits = limits;
		}

		unique_ptr<QueryResult> query_result;
		{
			ExecutionScope execution(limits);
			if (!execution.Active()) {
				CloseResult(connection, limits);
				connection.query_state = QuackQueryState::CANCELLED;
				connection.sql_query = "";
				return make_uniq<ErrorResponse>("Result execution time limit expired");
			}
			connection.duckdb_connection->context->ClearInterrupt();
			query_result = connection.duckdb_connection->SendQuery(effective_sql);
			if (query_result->HasError()) {
				if (limits->ExecutionExpired()) {
					CloseResult(connection, limits);
					connection.query_state = QuackQueryState::CANCELLED;
					connection.sql_query = "";
					return make_uniq<ErrorResponse>("Result execution time limit expired");
				}
				connection.query_state = QuackQueryState::CANCELLED;
				connection.sql_query = "";
				CloseResult(connection, limits);
				return make_uniq<ErrorResponse>(query_result->GetErrorObject());
			}
			if (query_result->names.empty()) {
				connection.query_state = QuackQueryState::CANCELLED;
				connection.sql_query = "";
				CloseResult(connection, limits);
				return make_uniq<ErrorResponse>("Query did not return any columns");
			}

			connection.duckdb_query_result = std::move(query_result);
		}
		// Fresh query → restart batch numbering. Clients' local state is re-initialized on
		// a new PREPARE, so indices start at 0 again.
		connection.next_batch_index = 1;

		auto max_chunks_per_batch = GetQuackUBigintSetting(db, "quack_fetch_batch_chunks", 12);

		auto names = connection.duckdb_query_result->names;
		auto types = connection.duckdb_query_result->types;

		vector<unique_ptr<DataChunkWrapper>> results;
		{
			ExecutionScope execution(limits);
			if (!execution.Active()) {
				CloseResult(connection, limits);
				connection.query_state = QuackQueryState::CANCELLED;
				connection.sql_query = "";
				return make_uniq<ErrorResponse>("Result execution time limit expired");
			}
			results = CreateBatch(Allocator::Get(db), connection.duckdb_query_result, max_chunks_per_batch);
		}
		if (limits->ExecutionExpired()) {
			CloseResult(connection, limits);
			connection.query_state = QuackQueryState::CANCELLED;
			connection.sql_query = "";
			return make_uniq<ErrorResponse>("Result execution time limit expired");
		}
		if (connection.duckdb_query_result && connection.duckdb_query_result->HasError()) {
			D_ASSERT(results.empty());

			auto error_message = connection.duckdb_query_result->GetErrorObject();
			CloseResult(connection, limits);
			connection.query_state = QuackQueryState::CANCELLED;
			connection.sql_query = "";
			return make_uniq<ErrorResponse>(std::move(error_message));
		}
		auto needs_more_fetch = connection.duckdb_query_result != nullptr;
		auto response = make_uniq<PrepareResponseMessage>(types, names, std::move(results), needs_more_fetch,
		                                                  connection.result_uuid);
		if (!limits->TryAccountSerializedBytes(SerializedMessageBytes(*response))) {
			CloseResult(connection, limits);
			connection.query_state = QuackQueryState::CANCELLED;
			connection.sql_query = "";
			return make_uniq<ErrorResponse>("Result exceeds quack_result_max_bytes (%llu bytes)",
		                                limits->result_max_bytes);
		}
		limits->Touch();
		if (!needs_more_fetch) {
			connection.query_state = QuackQueryState::FINISHED;
			CloseResult(connection, limits);
		}
		return response;
	}

	case MessageType::FETCH_REQUEST: {
		auto &fetch_request_message = received_message.Cast<FetchRequestMessage>();
		auto &connection = *connection_p;
		std::unique_lock<std::mutex> lock(connection.lock);

		shared_ptr<QuackResultLimits> limits;
		{
			std::lock_guard<std::mutex> guard(connection.result_limits_mutex);
			limits = connection.result_limits;
		}
		if (!connection.result_open || !limits || !limits->IsOpen() || connection.result_uuid != fetch_request_message.uuid) {
			return make_uniq<ErrorResponse>("Result has been closed");
		}
		if (limits->ExecutionExpired()) {
			CloseResult(connection, limits);
			connection.query_state = QuackQueryState::CANCELLED;
			connection.sql_query = "";
			return make_uniq<ErrorResponse>("Result execution time limit expired");
		}
		if (limits->LeaseExpired()) {
			CloseResult(connection, limits);
			connection.query_state = QuackQueryState::CANCELLED;
			connection.sql_query = "";
			return make_uniq<ErrorResponse>("Result lease expired");
		}
		if (connection.duckdb_query_result->HasError()) {
			auto error_message = connection.duckdb_query_result->GetErrorObject();
			CloseResult(connection, limits);
			return make_uniq<ErrorResponse>(std::move(error_message));
		}

		auto max_chunks_per_batch = GetQuackUBigintSetting(db, "quack_fetch_batch_chunks", 12);

		vector<unique_ptr<DataChunkWrapper>> results;
		{
			ExecutionScope execution(limits);
			if (!execution.Active()) {
				CloseResult(connection, limits);
				connection.query_state = QuackQueryState::CANCELLED;
				connection.sql_query = "";
				return make_uniq<ErrorResponse>("Result execution time limit expired");
			}
			results = CreateBatch(Allocator::Get(db), connection.duckdb_query_result, max_chunks_per_batch);
		}
		if (limits->ExecutionExpired()) {
			CloseResult(connection, limits);
			connection.query_state = QuackQueryState::CANCELLED;
			connection.sql_query = "";
			return make_uniq<ErrorResponse>("Result execution time limit expired");
		}
		if (connection.duckdb_query_result && connection.duckdb_query_result->HasError()) { // TODO this is duplicated
			D_ASSERT(results.empty());
			auto error_message = connection.duckdb_query_result->GetErrorObject();
			CloseResult(connection, limits);
			connection.query_state = QuackQueryState::CANCELLED;
			connection.sql_query = "";
			return make_uniq<ErrorResponse>(std::move(error_message));
		}
		auto assigned_batch_index = connection.next_batch_index++;
		auto needs_more_fetch = connection.duckdb_query_result != nullptr;
		auto response = make_uniq<FetchResponseMessage>(std::move(results), optional_idx(assigned_batch_index));
		if (!limits->TryAccountSerializedBytes(SerializedMessageBytes(*response))) {
			CloseResult(connection, limits);
			connection.query_state = QuackQueryState::CANCELLED;
			connection.sql_query = "";
			return make_uniq<ErrorResponse>("Result exceeds quack_result_max_bytes (%llu bytes)",
			                                limits->result_max_bytes);
		}
		limits->Touch();
		if (!needs_more_fetch) {
			connection.query_state = QuackQueryState::FINISHED;
			CloseResult(connection, limits);
		}
		return response;
	}

	case MessageType::APPEND_REQUEST: {
		auto &append_request_message = received_message.Cast<AppendRequestMessage>();
		auto &connection = *connection_p;

		// we never execute this query, but throw it at the authorization function so it can check if this user gets to
		// insert into this table
		auto dummy_insert_query =
		    StringUtil::Format("INSERT INTO %s.%s VALUES (NULL)", SQLIdentifier(append_request_message.SchemaName()),
		                       SQLIdentifier(append_request_message.TableName()));

		// TODO do not do this if there is no fun set
		{
			auto auth_result = EvaluateAuthQuery(
			    db, StringUtil::Format("SELECT %s(?, ?)", GetSettingString(db, "quack_authorization_function")),
			    Value(append_request_message.ConnectionId()), Value(dummy_insert_query));
			if (auth_result.IsNull() ||
			    (auth_result.type().id() == LogicalTypeId::BOOLEAN && !auth_result.GetValue<bool>())) {
				return make_uniq<ErrorResponse>("Authorization failed");
			}
		}

		std::unique_lock<std::mutex> lock(connection.lock);
		auto &context = *connection.duckdb_connection->context;
		auto table_info = context.TableInfo(append_request_message.SchemaName(), append_request_message.TableName());
		if (!table_info) {
			return make_uniq<ErrorResponse>("Table %s.%s does not exist",
			                                SQLIdentifier(append_request_message.SchemaName()),
			                                SQLIdentifier(append_request_message.TableName()));
		}
		try {
			ColumnDataCollection collection(Allocator::Get(context), append_request_message.AppendChunk().GetTypes());
			collection.Append(append_request_message.AppendChunk());
			connection.duckdb_connection->Append(*table_info, collection);
		} catch (std::exception &ex) {
			// apend failed - directly pass error to user
			return make_uniq<ErrorResponse>(ErrorData(ex));
		}
		return make_uniq<SuccessResponse>();
	}
	default: {
		return make_uniq<ErrorResponse>(
		    StringUtil::Format("Unimplemented message type %s", MessageTypeToString(received_message.Type())));
	}
	}
}
} // namespace duckdb
