"""FIT-LDAP lab: a web page to choose the systems and servers, start everything, and run and plot the experiments.

Runs on the host, because it operates Docker through ./fitctl; needs only Python 3.8. Whoever reaches it controls
Docker, so it listens on 127.0.0.1 alone and asks for the token printed at start-up.
"""
import collections
import http.client
import http.cookies
import http.server
import json
import os
import re
import secrets
import shutil
import signal
import subprocess
import sys
import threading
import time
import urllib.parse

HOME = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
EXPERIMENTS = os.path.join(HOME, 'experiments')
ENV = os.path.join(HOME, '.env')
PASSWORD = os.path.join(HOME, 'deploy', 'admin-password.txt')
REPLICAS = range(4)
GATEWAYS = (1, 2)
SERVICES = {*(f'replica{n}' for n in REPLICAS), *(f'gateway{n}' for n in GATEWAYS), 'web'}
MAX_BODY = 1 << 20
MAX_PEOPLE = 99_000
MAX_CLIENTS = 400  # the gateway accepts 500 connections from one address
OPERATIONS = ('search', 'add', 'modify', 'delete')
FAULTS = {
    'kill-ldap': ('kill', 'ldap'), 'kill-replica': ('kill', 'replica'), 'kill-gateway': ('kill', 'gateway'),
    'lie': ('attack', 'replica'), 'delay': ('attack', 'replica'), 'tamper': ('tamper', 'ldap'),
}


class Refused(Exception):
    """A request that cannot be served. The message is for the user."""

    def __init__(self, message, status=422, **more):
        super().__init__(message)
        self.status = status
        self.more = more


# ------------------------------------------------------------------------------------------------- configuration

def read_pairs():
    pairs = {}
    with open(os.path.join(HOME, 'docker', 'pairs'), encoding='utf-8') as file:
        for line in file:
            if ':' in line and not line.startswith('#'):
                system, servers = line.split(':', 1)
                pairs[system.strip()] = servers.split()
    return pairs


def read_env(path=None):
    if path is None:
        path = ENV if os.path.exists(ENV) else os.path.join(HOME, '.env.example')
    values = {}
    with open(path, encoding='utf-8') as file:
        for line in file:
            if '=' in line and not line.lstrip().startswith('#'):
                name, value = line.split('=', 1)
                values[name.strip()] = value.strip()
    return values


def write_env(changes):
    """Replaces only the given names, so that comments and the other options survive."""
    source = ENV if os.path.exists(ENV) else os.path.join(HOME, '.env.example')
    with open(source, encoding='utf-8') as file:
        lines = file.read().splitlines()
    pending = dict(changes)
    for index, line in enumerate(lines):
        name = line.split('=', 1)[0].strip()
        if '=' in line and name in changes:
            lines[index] = f'{name}={changes[name]}'
            pending.pop(name, None)
    lines += [f'{name}={value}' for name, value in pending.items()]
    with open(ENV + '.new', 'w', encoding='utf-8') as file:
        file.write('\n'.join(lines) + '\n')
    os.replace(ENV + '.new', ENV)


def current_choice():
    """Systems and servers in .env. An installation older than the lab has no OSn: compose.yaml has the defaults."""
    values = {**read_env(os.path.join(HOME, '.env.example')), **read_env()}
    return {'nodes': [{'os': values[f'OS{n}'], 'ldap': values[f'LDAP{n}']} for n in REPLICAS],
            'gateways': [values[f'GATEWAY{n}_OS'] for n in GATEWAYS]}


def checked_choice(body):
    pairs = read_pairs()
    nodes, gateways = body.get('nodes'), body.get('gateways')
    if not isinstance(nodes, list) or len(nodes) != len(REPLICAS) or not isinstance(gateways, list) \
            or len(gateways) != len(GATEWAYS) or not all(isinstance(node, dict) for node in nodes):
        raise Refused('Choose a system for the 4 replicas and the 2 gateways.', 400)
    for number, node in enumerate(nodes):
        if node.get('ldap') not in pairs.get(str(node.get('os')), []):
            raise Refused(f'Replica {number}: {node.get("ldap")} does not run on {node.get("os")}.')
    for system in gateways:
        if str(system) not in pairs:
            raise Refused(f'Unknown system: {system}')
    return {'nodes': [{'os': node['os'], 'ldap': node['ldap']} for node in nodes], 'gateways': list(gateways)}


def installed():
    return os.path.isdir(os.path.join(HOME, 'deploy', 'public')) and os.path.exists(ENV)


# ------------------------------------------------------------------------------------------------- jobs

class Cancelled(Exception):
    pass


class Job:
    """Something that takes long. There is at most one at a time, as they would disturb each other."""

    def __init__(self, kind, title, work):
        self.id = secrets.token_hex(6)
        self.kind = kind
        self.title = title
        self.status = 'running'
        self.started = time.time()
        self.ended = None
        self.experiment = None
        self.progress = None  # [done, total]
        self.lines = collections.deque(maxlen=3000)
        self.count = 0
        self.cancelled = False
        self.processes = set()
        self.lock = threading.Lock()
        self.thread = threading.Thread(target=self._run, args=(work,), daemon=True)

    def _run(self, work):
        try:
            work(self)
            self.status = 'done'
        except Cancelled:
            self.log('Cancelled.')
            self.status = 'cancelled'
        except Refused as error:
            self.log(str(error))
            self.status = 'failed'
        except Exception as error:  # the page must show whatever it was
            self.log(f'{type(error).__name__}: {error}')
            self.status = 'failed'
        finally:
            self.ended = time.time()
            MONITOR.wake()

    def log(self, line):
        line = re.sub(r'\x1b\[[0-9;?]*[A-Za-z]', '', line).rstrip()
        if line:
            with self.lock:
                self.lines.append(line)
                self.count += 1

    def run(self, arguments, answer=None, env=None, output=None, always=False):
        """Runs a command to the end. "output" receives each line of its standard output; with "always" it runs,
        and is left alone, even if the job has been cancelled: it is what undoes a fault."""
        if self.cancelled and not always:
            raise Cancelled()
        self.log('$ ' + ' '.join(arguments))
        process = subprocess.Popen(
            arguments, cwd=HOME, env={**os.environ, 'BUILDKIT_PROGRESS': 'plain', **(env or {})},
            stdin=subprocess.PIPE if answer else subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            encoding='utf-8', errors='replace', start_new_session=True)
        if not always:
            with self.lock:
                self.processes.add(process)
            if self.cancelled:
                self._stop(process)
        try:
            if answer:
                process.stdin.write(answer + '\n')
                process.stdin.close()
            reader = threading.Thread(target=self._read_errors, args=(process.stderr,), daemon=True)
            reader.start()
            for line in process.stdout:
                if output:
                    output(line.rstrip('\n'))
                else:
                    self.log(line)
            code = process.wait()
            reader.join(5)
        finally:
            with self.lock:
                self.processes.discard(process)
        if self.cancelled and not always:
            raise Cancelled()
        if code:
            raise Refused(f'The command ended with error {code}.')

    def _read_errors(self, stream):
        for line in stream:
            done = re.match(r'populate: (\d+)/(\d+) ', line)
            if done:
                self.progress = [int(done.group(1)), int(done.group(2))]
            self.log(line)

    @staticmethod
    def _stop(process):
        try:
            os.killpg(process.pid, signal.SIGTERM)
        except ProcessLookupError:
            pass

    def cancel(self):
        with self.lock:
            self.cancelled = True
            running = list(self.processes)
        for process in running:
            self._stop(process)

    def describe(self, since):
        with self.lock:
            first = self.count - len(self.lines)
            lines = list(self.lines)[max(0, since - first):]
            return {'id': self.id, 'kind': self.kind, 'title': self.title, 'status': self.status,
                    'seconds': round((self.ended or time.time()) - self.started), 'progress': self.progress,
                    'experiment': self.experiment, 'lines': lines, 'next': self.count}


class Jobs:
    def __init__(self):
        self.lock = threading.Lock()
        self.last = None

    def running(self):
        job = self.last
        return job if job and job.status == 'running' else None

    def start(self, kind, title, work):
        with self.lock:
            busy = self.running()
            if busy:
                raise Refused(f'Wait for the current task to finish: {busy.title}.', 409)
            self.last = Job(kind, title, work)
            self.last.thread.start()
            return self.last


JOBS = Jobs()


def fitctl(*arguments):
    return [os.path.join(HOME, 'fitctl'), *arguments]


# ------------------------------------------------------------------------------------------------- state

def command_output(arguments, timeout=20):
    try:
        result = subprocess.run(arguments, cwd=HOME, capture_output=True, encoding='utf-8', errors='replace',
                                timeout=timeout, stdin=subprocess.DEVNULL)
        return result.returncode, result.stdout, result.stderr
    except (OSError, subprocess.TimeoutExpired) as error:
        return 1, '', str(error)


def docker_problem():
    if not shutil.which('docker'):
        return 'Docker is not installed. Install Docker 23 or later with the Compose plugin.'
    if command_output(['docker', 'compose', 'version'])[0]:
        return 'The Docker Compose plugin is not installed.'
    code, _, error = command_output(['docker', 'version', '--format', '{{.Server.Version}}'])
    return f'Docker does not answer: {(error.strip().splitlines() or ["unknown error"])[-1]}' if code else None


def containers():
    code, output, _ = command_output(['docker', 'compose', 'ps', '-a', '--format', 'json'])
    if code:
        return []
    found = []
    for line in output.splitlines():
        # one object per line, or a single list in older versions
        value = json.loads(line)
        found += value if isinstance(value, list) else [value]
    return [{'service': c['Service'], 'state': c['State'], 'health': c.get('Health', '')} for c in found
            if c['Service'] in SERVICES]  # and not the tools, which come and go


def has_data():
    return any(re.match('fit-ldap_node[0-3]-', name)
               for name in command_output(['docker', 'volume', 'ls', '-q'])[1].split())


class Monitor:
    """Watches Docker and the nodes while somebody has the page open, so that requests never wait for them."""

    def __init__(self):
        self.state = {'checked': False, 'docker': None, 'containers': [], 'data': False, 'nodes': None}
        self.asked = 0
        self.event = threading.Event()

    def wake(self):
        self.event.set()

    def read(self):
        idle = time.time() - self.asked > 15
        self.asked = time.time()
        if idle:
            self.wake()
        return self.state

    def loop(self):
        while True:
            self.event.wait(5)
            self.event.clear()
            if time.time() - self.asked > 15:
                continue
            try:
                self.check()
            except Exception as error:  # a surprise in one round must not end the watch
                print(f'lab: {type(error).__name__}: {error}', file=sys.stderr)

    def check(self):
        job = JOBS.running()
        measuring = job and job.kind == 'experiment'
        problem = docker_problem()
        found = [] if problem or not os.path.exists(ENV) else containers()
        nodes = self.state['nodes']
        if not any(c['service'] == 'web' and c['state'] == 'running' for c in found):
            nodes = None
        elif not measuring:  # asking for the state is an operation too, and would count in the measurement
            try:
                nodes = CONSOLE.call('status', {}, timeout=8)['nodes']
            except (Refused, OSError, http.client.HTTPException, ValueError):
                nodes = None
        self.state = {'checked': True, 'docker': problem, 'containers': found,
                      'data': not problem and has_data(), 'nodes': nodes}


MONITOR = Monitor()


def require_running():
    found = {c['service'] for c in containers() if c['state'] == 'running'}
    if 'web' not in found or not found & {'gateway1', 'gateway2'}:
        raise Refused('The environment is not running. Start it first.', 409)


# ------------------------------------------------------------------------------------------------- LDAP client

class Console:
    """The client side: the web console already is an LDAP client, so the lab signs in to it as the administrator."""

    ACTIONS = ('search', 'add', 'modify', 'delete')

    def __init__(self):
        self.cookie = None
        self.lock = threading.Lock()

    @staticmethod
    def address():
        host, _, port = read_env().get('CONSOLE', '127.0.0.1:8080').rpartition(':')
        return ('127.0.0.1' if host in ('', '0.0.0.0') else host), int(port)

    def _post(self, action, body, timeout):
        connection = http.client.HTTPConnection(*self.address(), timeout=timeout)
        try:
            headers = {'Content-Type': 'application/json'}
            if self.cookie:
                headers['Cookie'] = self.cookie
            connection.request('POST', '/api/' + action, json.dumps(body), headers)
            reply = connection.getresponse()
            result = json.loads(reply.read())
            if reply.getheader('Set-Cookie'):
                self.cookie = reply.getheader('Set-Cookie').split(';')[0]
            return reply.status, result
        finally:
            connection.close()

    def login(self, password, timeout=50):
        status, result = self._post('login', {'user': 'admin', 'password': password}, timeout)
        if status == 401:
            raise Refused('The password of the administrator is no longer the one in deploy/admin-password.txt.',
                          422, needPassword=True)
        if status != 200:
            raise Refused(result.get('error', 'The console refused the sign-in.'))

    def call(self, action, body, timeout=50):
        status, result = self._post(action, body, timeout) if self.cookie else (401, {})
        if status == 401:
            with self.lock:
                with open(PASSWORD, encoding='utf-8') as file:
                    self.login(file.read().strip(), timeout)
            status, result = self._post(action, body, timeout)
        if status != 200:
            raise Refused(result.get('error', 'The console refused the request.'))
        return result


CONSOLE = Console()


def ldap(body):
    action = body.get('action')
    if action not in Console.ACTIONS:
        raise Refused('Unknown operation.', 400)
    start = time.perf_counter()
    try:
        result = CONSOLE.call(action, body.get('request') or {})
    except (OSError, http.client.HTTPException, ValueError):
        raise Refused('The console does not answer. Is the environment running?', 503) from None
    result['milliseconds'] = round((time.perf_counter() - start) * 1000, 1)
    return result


def set_password(body):
    password = str(body.get('password') or '')
    try:
        CONSOLE.login(password)
    except (OSError, http.client.HTTPException, ValueError):
        raise Refused('The console does not answer. Is the environment running?', 503) from None
    except Refused as error:
        raise Refused('That is not the password either.' if error.more else str(error)) from None
    with open(PASSWORD, 'w', encoding='utf-8') as file:  # keeps the permissions of the file
        file.write(password)
    return {}


# ------------------------------------------------------------------------------------------------- environment

def start(body):
    choice = checked_choice(body)
    problem = docker_problem()
    if problem:
        raise Refused(problem)
    ready = installed()
    # Servers that were filled at different moments would disagree, and the four may be changing at once.
    erase = ready and choice['nodes'] != current_choice()['nodes'] and has_data()
    if erase and not body.get('erase'):
        raise Refused('Changing the replicas erases the directory.', 409, needErase=True)
    changes = {}
    for number, node in enumerate(choice['nodes']):
        changes.update({f'OS{number}': node['os'], f'LDAP{number}': node['ldap']})
    changes.update({f'GATEWAY{n}_OS': choice['gateways'][n - 1] for n in GATEWAYS})

    def work(job):
        if erase:
            job.run(fitctl('reset'), answer='reset')
        write_env(changes)
        if not ready:
            job.run(fitctl('init'))
        CONSOLE.cookie = None
        job.run(fitctl('up'))

    return JOBS.start('environment', 'Starting the environment', work)


def simple(title, arguments, answer=None, kind='environment'):
    return JOBS.start(kind, title, lambda job: job.run(fitctl(*arguments), answer=answer))


def stop(_):
    return simple('Stopping the environment', ['down'])


def destroy(_):
    return simple('Deleting the directory and the keys', ['destroy'], 'destroy')


def rejuvenate(_):
    require_running()
    return simple('Proactive recovery of the four nodes', ['rejuvenate'])


def populate(body):
    require_running()
    if body.get('clear'):
        return simple('Deleting the generated people', ['populate', 'clear'], kind='client')
    people = integer(body, 'entries', 1, MAX_PEOPLE)
    return simple(f'Creating {people} people', ['populate', str(people)], kind='client')


def fault_command(fault, number):
    """The commands that cause a fault and undo it, or None if it repairs itself."""
    if fault not in FAULTS:
        raise Refused('Unknown fault.', 400)
    command, part = FAULTS[fault]
    if number not in (GATEWAYS if part == 'gateway' else REPLICAS):
        raise Refused(f'There is no {part} {number}.', 400)
    target = f'{part}{number}'
    if command == 'kill':
        return ['kill', target], ['heal', target]
    if command == 'attack':
        return ['attack', str(number), fault], ['heal', target]
    return ['tamper', str(number)], None


def cause_fault(body):
    require_running()
    command, _ = fault_command(body.get('fault'), body.get('number'))
    return simple('Causing a fault: ' + ' '.join(command), command, kind='fault')


def heal(body):
    target = str(body.get('target'))
    if not re.fullmatch('(replica|ldap)[0-3]|gateway[12]', target):
        raise Refused('Unknown target.', 400)
    return simple(f'Recovering {target}', ['heal', target], kind='fault')


# ------------------------------------------------------------------------------------------------- experiments

def integer(body, name, low, high):
    value = body.get(name)
    if not isinstance(value, int) or isinstance(value, bool) or not low <= value <= high:
        raise Refused(f'"{name}" must be a whole number from {low} to {high}.')
    return value


def integers(body, name, low, high, most):
    values = body.get(name)
    if not isinstance(values, list) or not 1 <= len(values) <= most:
        raise Refused(f'"{name}" takes from 1 to {most} numbers.')
    return sorted({integer({name: value}, name, low, high) for value in values})


def new_experiment(body, kind, parameters):
    return {'id': time.strftime('%Y%m%d-%H%M%S-') + secrets.token_hex(2), 'kind': kind,
            'name': str(body.get('name') or '').strip()[:80] or 'Experiment ' + time.strftime('%H:%M'),
            'created': time.strftime('%Y-%m-%dT%H:%M:%S'), 'processors': os.cpu_count(),
            'environment': current_choice(), 'parameters': parameters, 'complete': False, 'rows': []}


def save(experiment):
    os.makedirs(EXPERIMENTS, exist_ok=True)
    path = os.path.join(EXPERIMENTS, experiment['id'] + '.json')
    with open(path + '.new', 'w', encoding='utf-8') as file:
        json.dump(experiment, file, ensure_ascii=False, indent=1)
    os.replace(path + '.new', path)


def read_rows(experiment, on_row):
    """Turns the CSV of the tools into the rows of the experiment, as it arrives."""
    header = []

    def line(text):
        cells = text.split(',')
        if not header:
            if cells[-1] == 'errors':
                header.extend(cells)
                on_row(None)
        elif len(cells) == len(header):
            experiment['rows'].append({name: cell if name == 'operation' else float(cell) if '.' in cell else int(cell)
                                       for name, cell in zip(header, cells)})
            on_row(experiment['rows'][-1])
    return line


def comma(values):
    return ','.join(map(str, values))


def first_gateway(body):
    first = body.get('gateway', 1)
    if first not in GATEWAYS:
        raise Refused('Choose gateway 1 or 2.', 400)
    return f'gateway{first},gateway{3 - first}'


def throughput(body):
    operations = body.get('operations')
    if not isinstance(operations, list) or not operations or not set(operations) <= set(OPERATIONS):
        raise Refused('Choose at least one operation.')
    parameters = {
        'operations': [name for name in OPERATIONS if name in operations],
        'clients': integers(body, 'clients', 1, MAX_CLIENTS, 5),
        'sizes': integers(body, 'sizes', 1, 65536, 10),
        'perClient': integer(body, 'perClient', 1, 100_000),
        'runs': integer(body, 'runs', 1, 50),
        'entries': integer(body, 'entries', 0, MAX_PEOPLE),
        'gateways': first_gateway(body),
    }
    require_running()
    experiment = new_experiment(body, 'throughput', parameters)
    total = (len(parameters['operations']) * len(parameters['clients']) * len(parameters['sizes'])
             * parameters['runs'])

    def work(job):
        job.experiment = experiment

        def on_row(row):
            job.progress = [len(experiment['rows']), total]
            if row:
                job.log('{operation}: {clients} clients, {bytes} bytes, run {run}: '
                        '{operations_per_second} operations/s'.format(**row))
        try:
            job.run(fitctl('bench'), output=read_rows(experiment, on_row), env={
                'BENCH_TYPES': comma(parameters['operations']), 'BENCH_CLIENTS': comma(parameters['clients']),
                'BENCH_SIZES': comma(parameters['sizes']), 'BENCH_OPERATIONS': str(parameters['perClient']),
                'BENCH_RUNS': str(parameters['runs']), 'BENCH_ENTRIES': str(parameters['entries']),
                'BENCH_GATEWAYS': parameters['gateways']})
            experiment['complete'] = len(experiment['rows']) == total
        finally:
            if experiment['rows']:
                save(experiment)

    return JOBS.start('experiment', f'Experiment: {experiment["name"]}', work)


def resilience(body):
    """A constant load, during which a fault happens and is then undone."""
    duration = integer(body, 'seconds', 10, 1800)
    parameters = {
        'operation': body.get('operation'), 'clients': integer(body, 'clients', 1, MAX_CLIENTS),
        'size': integer(body, 'size', 1, 65536), 'seconds': duration, 'fault': body.get('fault'),
        'number': body.get('number'), 'at': integer(body, 'at', 1, duration - 1),
        'healAt': integer(body, 'healAt', 2, duration), 'gateways': first_gateway(body),
    }
    if parameters['operation'] not in ('search', 'modify'):
        raise Refused('The load is made of searches or modifications.')
    if parameters['healAt'] <= parameters['at']:
        raise Refused('The recovery must come after the fault.')
    cause, undo = fault_command(parameters['fault'], parameters['number'])
    require_running()
    experiment = new_experiment(body, 'resilience', parameters)
    experiment['events'] = []

    def work(job):
        job.experiment = experiment
        begun = threading.Event()
        over = threading.Event()
        zero = []
        failures = []
        caused = []

        def on_row(row):
            if row is None:
                zero.append(time.monotonic())
                begun.set()
            else:
                job.progress = [row['second'], duration]

        def step(name, command):
            if not zero:  # the load never began
                job.run(fitctl(*command), always=True)
                return
            event = {'name': name, 'start': round(time.monotonic() - zero[0], 1)}
            experiment['events'].append(event)
            job.run(fitctl(*command), always=True)
            event['end'] = round(time.monotonic() - zero[0], 1)

        def script():
            begun.wait()
            try:
                if zero and not over.wait(max(0.0, zero[0] + parameters['at'] - time.monotonic())):
                    caused.append(True)
                    step(' '.join(cause), cause)
                    if undo:
                        over.wait(max(0.0, zero[0] + parameters['healAt'] - time.monotonic()))
            except Exception as error:
                failures.append(error)
            finally:
                if caused and undo:
                    try:
                        step(' '.join(undo), undo)
                    except Exception as error:
                        failures.append(error)

        if cause[0] == 'attack':
            # the injector needs the replica to be restarted, which must not count as an effect of the attack
            try:
                job.run(fitctl('attack', cause[1], 'none'))
            except Exception:
                job.run(fitctl(*undo), always=True)
                raise
            caused.append(True)
        director = threading.Thread(target=script, daemon=True)
        director.start()
        try:
            job.run(fitctl('load'), output=read_rows(experiment, on_row), env={
                'BENCH_TYPES': parameters['operation'], 'BENCH_CLIENTS': str(parameters['clients']),
                'BENCH_SIZES': str(parameters['size']), 'BENCH_SECONDS': str(duration),
                'BENCH_GATEWAYS': parameters['gateways']})
            experiment['complete'] = len(experiment['rows']) == duration
        finally:
            over.set()
            begun.set()
            director.join()  # the environment must be whole again before the next task
            experiment['complete'] = experiment['complete'] and not failures
            if experiment['rows']:
                save(experiment)
        if failures:
            raise failures[0]

    return JOBS.start('experiment', f'Experiment: {experiment["name"]}', work)


def experiments():
    found = []
    if os.path.isdir(EXPERIMENTS):
        for name in sorted(os.listdir(EXPERIMENTS), reverse=True):
            if name.endswith('.json'):
                try:
                    with open(os.path.join(EXPERIMENTS, name), encoding='utf-8') as file:
                        found.append(json.load(file))
                except (OSError, ValueError) as error:
                    print(f'lab: skipping {name}: {error}', file=sys.stderr)
    return {'experiments': found}


def delete_experiment(body):
    identifier = str(body.get('id'))
    if not re.fullmatch(r'[0-9]{8}-[0-9]{6}-[0-9a-f]{4}', identifier):
        raise Refused('Unknown experiment.', 400)
    try:
        os.remove(os.path.join(EXPERIMENTS, identifier + '.json'))
    except FileNotFoundError:
        raise Refused('That experiment no longer exists.', 404) from None
    return {}


# ------------------------------------------------------------------------------------------------- HTTP

def state(body):
    job = JOBS.last
    since = body.get('since') if job and body.get('job') == job.id else 0
    return {**MONITOR.read(), 'pairs': read_pairs(), 'choice': current_choice(), 'installed': installed(),
            'base': read_env().get('BASE_DN'), 'console': '%s:%d' % Console.address(),
            'job': job.describe(since if isinstance(since, int) else 0) if job else None}


def cancel(_):
    job = JOBS.running()
    if job:
        job.cancel()
    return {}


ROUTES = {
    'state': state, 'cancel': cancel, 'start': start, 'stop': stop, 'destroy': destroy, 'rejuvenate': rejuvenate,
    'fault': cause_fault, 'heal': heal, 'populate': populate, 'ldap': ldap, 'password': set_password,
    'throughput': throughput, 'resilience': resilience, 'experiments': lambda _: experiments(),
    'delete-experiment': delete_experiment,
}


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = 'HTTP/1.1'
    token = ''

    def log_message(self, *_):
        pass

    def reply(self, status, body, kind, headers=()):
        self.send_response(status)
        self.send_header('Content-Type', kind)
        self.send_header('Content-Length', str(len(body)))
        self.send_header('Cache-Control', 'no-store')
        self.send_header('X-Content-Type-Options', 'nosniff')
        for name, value in headers:
            self.send_header(name, value)
        self.end_headers()
        self.wfile.write(body)

    def allowed(self):
        cookies = http.cookies.SimpleCookie()
        try:
            cookies.load(self.headers.get('Cookie', ''))
        except http.cookies.CookieError:
            return False
        return 'fitlab' in cookies and secrets.compare_digest(cookies['fitlab'].value.encode(), self.token.encode())

    def do_GET(self):
        url = urllib.parse.urlsplit(self.path)
        if url.path != '/':
            return self.reply(404, b'Not found', 'text/plain')
        given = urllib.parse.parse_qs(url.query).get('token', [''])[0]
        if secrets.compare_digest(given.encode(), self.token.encode()):
            # the token leaves the address bar, and with it the history
            return self.reply(303, b'', 'text/plain', [
                ('Location', '/'), ('Set-Cookie', f'fitlab={self.token}; HttpOnly; SameSite=Strict; Path=/')])
        if not self.allowed():
            return self.reply(403, b'Open the address printed by ./fitctl lab, which carries the access token.',
                              'text/plain')
        with open(os.path.join(HOME, 'lab', 'index.html'), 'rb') as file:
            page = file.read()
        return self.reply(200, page, 'text/html; charset=utf-8', [(
            'Content-Security-Policy',
            "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'; "
            "img-src blob: data:; frame-ancestors 'none'; base-uri 'none'; form-action 'none'")])

    def do_POST(self):
        status = 200
        try:
            # a page of another site can send neither this content type nor the cookie
            if not self.headers.get('Content-Type', '').startswith('application/json'):
                raise Refused('Invalid request.', 400)
            length = int(self.headers.get('Content-Length') or 0)
            if not 0 <= length <= MAX_BODY:
                self.close_connection = True
                raise Refused('Request too large.', 413)
            content = self.rfile.read(length)
            if not self.allowed():
                raise Refused('Open again the address printed by ./fitctl lab.', 403)
            body = json.loads(content or b'{}')
            route = ROUTES.get(self.path[len('/api/'):]) if self.path.startswith('/api/') else None
            if route is None or not isinstance(body, dict):
                raise Refused('Invalid request.', 400)
            result = route(body)
            if isinstance(result, Job):
                result = {'job': result.id}
        except Refused as error:
            status, result = error.status, {'error': str(error), **error.more}
        except ValueError:
            status, result = 400, {'error': 'Invalid request.'}
        except Exception as error:
            print(f'lab: {self.path}: {type(error).__name__}: {error}', file=sys.stderr)
            status, result = 500, {'error': f'Internal error: {error}'}
        self.reply(status, json.dumps(result, ensure_ascii=False).encode(), 'application/json')


class Server(http.server.ThreadingHTTPServer):
    daemon_threads = True

    def handle_error(self, request, client_address):
        if not isinstance(sys.exc_info()[1], ConnectionError):  # the browser gave up waiting
            super().handle_error(request, client_address)


def main():
    try:
        port = int(sys.argv[1]) if len(sys.argv) > 1 else 8000
        server = Server(('127.0.0.1', port), Handler)
    except (ValueError, OverflowError):
        sys.exit('Usage: ./fitctl lab [PORT]')
    except OSError as error:
        sys.exit(f'Port {port} cannot be used ({error.strerror}). Choose another one: ./fitctl lab PORT')
    Handler.token = os.environ.get('LAB_TOKEN') or secrets.token_urlsafe(24)
    threading.Thread(target=MONITOR.loop, daemon=True).start()
    signal.signal(signal.SIGTERM, lambda *_: sys.exit(0))
    print(f'FIT-LDAP lab: http://127.0.0.1:{port}/?token={Handler.token}\nPress Ctrl+C to end it; '
          'the environment keeps running.', flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        job = JOBS.running()
        if job:
            print('Ending the current task...', flush=True)
            job.cancel()
            job.thread.join()


if __name__ == '__main__':
    main()
