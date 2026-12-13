# Todo CLI App

A simple command-line Todo application that demonstrates the usage of Eidetica with multiple store types.

## Overview

This Todo CLI application demonstrates how Eidetica can be used to build a simple database-backed application with multiple data structures. The app allows you to:

### Todo Management (Table)

- Add new tasks to your todo list
- Mark tasks as complete
- List all tasks with their completion status

### User Information Management (YDoc)

- Set and update user information (name, email, bio)
- View current user information
- Set and update user preferences
- View all user preferences

The app uses an embedded SQLite backend. The default database file is `todo.db` in the current directory.
Pass `--database-path` to use a different file, and reuse that path on later invocations.

## Usage

From the repository root:

```bash
cargo run -p example-todo -- --database-path /path/to/todo.db <COMMAND>
```

Available commands:

### Todo Commands

- `add <TITLE>` - Add a new task
- `complete <ID>` - Mark a task as complete
- `list` - List all tasks

### User Information Commands

- `set-user [--name NAME] [--email EMAIL] [--bio BIO]` - Set or update user information
- `show-user` - Display current user information
- `set-pref <KEY> <VALUE>` - Set a user preference
- `show-prefs` - Display all user preferences

## Example Session

From the repository root, choose a new file for the first run:

```bash
cargo run -p example-todo -- --database-path my-todos.db add "Buy groceries"
cargo run -p example-todo -- --database-path my-todos.db list
```

The first command creates the embedded instance, bootstraps the passwordless `todo-user` Account as admin, and creates the todo database.
The second command reopens the same SQLite file, logs in as `todo-user`, and lists the saved task.
Use the ID printed by `add` or `list` with `complete <ID>`.

## How It Works

This app demonstrates several Eidetica features and store types:

- **Instance**: The main database interface
- **SQLite**: Embedded storage that persists committed transactions to a local file
- **Database**: A hierarchical data structure containing multiple stores
- **Table**: A store type for storing record-like data (used for todos)
- **YDoc**: A Y-CRDT based store for collaborative data structures (used for user info and preferences)

### Data Organization

The application uses three separate stores within a single database:

1. **"todos"** (Table<Todo>): Stores todo items with automatic ID generation
2. **"user_info"** (YDoc): Stores user profile information using Y-CRDT Maps
3. **"user_prefs"** (YDoc): Stores user preferences using Y-CRDT Maps

This demonstrates how different store types can coexist within the same Eidetica database, each optimized for their specific use case.

## Data Model

### Todo Items (Table)

Each todo item has:

- A title
- A completion status
- Creation timestamp
- Completion timestamp (when completed)

The unique ID for each task is provided by the Eidetica Table, which automatically generates and manages primary keys.

### User Information (YDoc)

User information is stored in Y-CRDT Maps within the YDoc store:

- **user_info**: Contains name, email, bio fields
- **preferences**: Contains user preference key-value pairs

The Y-CRDT structure allows for eventual consistency and conflict-free merging in collaborative scenarios.

## Smoke Test

From the repository root, run:

```bash
nix develop -c just test todo
```

The script uses a disposable SQLite file in a temporary directory.
It completes a task by its exact ID and checks that both the completed task and the changed preference are present after reopening the file in separate CLI processes.

## Account root reference

The app stores its todo database ID as the `todo`/`list` reference in its Account only on first embedded-instance creation.
Returning sessions open that ID directly: display-name changes do not affect discovery and unrelated databases are not scanned.
If the reference is absent after login, the command exits with an error containing `todo list reference is missing; this data file needs explicit repair`.
An invalid reference, unavailable target or permission failure also results in an error.
Setup uses the embedded backend's exclusive ownership; this is not a distributed uniqueness protocol.
The app does not scan for a replacement database, repair missing references, or migrate older example files.
