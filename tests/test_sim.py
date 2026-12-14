import unittest

from internet_system.sim import (Clock, Future, SimError, SimRunaway, SimStalled, SimTimeout, failed, is_generator, resolved,
                                 sleep, spawn, with_timeout)


class ClockTests(unittest.TestCase):
    def test_events_run_in_time_order(self):
        c, seen = Clock(), []
        c.schedule(30, seen.append, "c")
        c.schedule(10, seen.append, "a")
        c.schedule(20, seen.append, "b")
        c.run_for(100)
        self.assertEqual(seen, ["a", "b", "c"])

    def test_ties_run_in_insertion_order(self):
        c, seen = Clock(), []
        for x in "abcd":
            c.schedule(5, seen.append, x)
        c.run_for(5)
        self.assertEqual(seen, list("abcd"))

    def test_time_only_moves_with_events(self):
        c = Clock()
        c.schedule(40, lambda: None)
        self.assertEqual(c.now, 0)
        c.step()
        self.assertEqual(c.now, 40)

    def test_cancelled_timer_does_not_fire(self):
        c, seen = Clock(), []
        t = c.schedule(5, seen.append, 1)
        t.cancel()
        c.run_for(10)
        self.assertEqual(seen, [])
        self.assertEqual(c.pending(), 0)

    def test_run_for_advances_clock_even_when_idle(self):
        c = Clock()
        c.run_for(250)
        self.assertEqual(c.now, 250)

    def test_run_for_leaves_later_events_pending(self):
        c, seen = Clock(), []
        c.schedule(500, seen.append, 1)
        c.run_for(100)
        self.assertEqual((seen, c.pending()), ([], 1))

    def test_negative_delay_rejected(self):
        with self.assertRaises(ValueError):
            Clock().schedule(-1, lambda: None)

    def test_events_can_schedule_events(self):
        c, seen = Clock(), []

        def tick(n):
            seen.append((c.now, n))
            if n < 3:
                c.schedule(10, tick, n + 1)

        c.schedule(0, tick, 0)
        c.run_for(100)
        self.assertEqual(seen, [(0, 0), (10, 1), (20, 2), (30, 3)])

    def test_run_until_stops_when_condition_true(self):
        c, box = Clock(), []
        c.schedule(7, box.append, 1)
        c.schedule(9, box.append, 2)
        c.run_until(lambda: bool(box))
        self.assertEqual((box, c.now), ([1], 7))

    def test_run_until_stalls_when_nothing_pending(self):
        with self.assertRaises(SimStalled):
            Clock().run_until(lambda: False)

    def test_run_until_times_out_in_virtual_time(self):
        c = Clock()
        c.schedule(10_000, lambda: None)
        with self.assertRaises(SimTimeout):
            c.run_until(lambda: False, timeout_ms=100)
        self.assertEqual(c.now, 100)

    def test_runaway_loop_is_stopped(self):
        c = Clock()

        def loop():
            c.schedule(0, loop)

        c.schedule(0, loop)
        with self.assertRaises(SimRunaway):
            c.run_until(lambda: False, max_events=500)

    def test_events_run_counter(self):
        c = Clock()
        for _ in range(5):
            c.schedule(1, lambda: None)
        c.run_for(10)
        self.assertEqual(c.events_run, 5)


class FutureTests(unittest.TestCase):
    def test_result_and_callbacks(self):
        f, seen = Future(), []
        f.add_done_callback(lambda x: seen.append(x.value))
        self.assertTrue(f.set_result(5))
        self.assertEqual((seen, f.result()), ([5], 5))

    def test_second_resolution_is_ignored(self):
        f = Future()
        f.set_result(1)
        self.assertFalse(f.set_result(2))
        self.assertFalse(f.set_error(ValueError()))
        self.assertEqual(f.result(), 1)

    def test_error_is_raised_by_result(self):
        f = failed(KeyError("x"))
        with self.assertRaises(KeyError):
            f.result()

    def test_callback_on_done_future_runs_immediately(self):
        seen = []
        resolved(3).add_done_callback(lambda f: seen.append(f.value))
        self.assertEqual(seen, [3])

    def test_result_of_pending_future_is_an_error(self):
        with self.assertRaises(SimError):
            Future().result()


class SpawnTests(unittest.TestCase):
    def test_generator_return_value(self):
        def g():
            a = yield resolved(2)
            b = yield resolved(3)
            return a * b

        self.assertEqual(spawn(g()).result(), 6)

    def test_waits_for_pending_future(self):
        gate = Future()

        def g():
            v = yield gate
            return v + 1

        t = spawn(g())
        self.assertFalse(t.done)
        gate.set_result(41)
        self.assertEqual(t.result(), 42)

    def test_error_is_thrown_into_the_generator(self):
        def g():
            try:
                yield failed(ValueError("boom"))
            except ValueError as e:
                return f"caught {e}"

        self.assertEqual(spawn(g()).result(), "caught boom")

    def test_uncaught_error_fails_the_task(self):
        def g():
            yield resolved(1)
            raise RuntimeError("bad")

        with self.assertRaises(RuntimeError):
            spawn(g()).result()

    def test_yielding_a_non_future_fails_the_task(self):
        def g():
            yield 5

        with self.assertRaises(SimError):
            spawn(g()).result()

    def test_yield_from_composes(self):
        def inner():
            x = yield resolved(10)
            return x + 1

        def outer():
            a = yield from inner()
            b = yield from inner()
            return a + b

        self.assertEqual(spawn(outer()).result(), 22)

    def test_long_chain_of_ready_futures_does_not_overflow_the_stack(self):
        def g():
            n = 0
            for _ in range(20_000):
                n += yield resolved(1)
            return n

        self.assertEqual(spawn(g()).result(), 20_000)

    def test_is_generator(self):
        def g():
            yield 1

        self.assertTrue(is_generator(g()))
        self.assertFalse(is_generator(lambda: 1))
        self.assertFalse(is_generator([1]))

    def test_sleep_uses_virtual_time(self):
        c = Clock()

        def g():
            yield sleep(c, 250)
            return c.now

        t = spawn(g())
        c.run_for(1000)
        self.assertEqual(t.result(), 250)

    def test_with_timeout_expires(self):
        c, never = Clock(), Future()
        f = with_timeout(c, never, 50, SimTimeout("late"))
        c.run_for(100)
        with self.assertRaises(SimTimeout):
            f.result()

    def test_with_timeout_passes_result_and_cancels_timer(self):
        c, inner = Clock(), Future()
        f = with_timeout(c, inner, 50, SimTimeout("late"))
        inner.set_result("ok")
        c.run_for(100)
        self.assertEqual(f.result(), "ok")

    def test_with_timeout_passes_errors(self):
        c, inner = Clock(), Future()
        f = with_timeout(c, inner, 50, SimTimeout("late"))
        inner.set_error(KeyError("k"))
        with self.assertRaises(KeyError):
            f.result()


if __name__ == "__main__":
    unittest.main()
