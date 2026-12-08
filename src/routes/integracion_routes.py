class RutasIntegracion:
    @staticmethod
    def conectar(router):
        # Solo los path/método que necesitan el protocolo propio toman su variante cifrada.
        nuevas = [r for r in router.routes if getattr(r.endpoint, '__name__', '').startswith('integracion_')]
        claves = {(r.path, metodo) for r in nuevas for metodo in r.methods}
        anteriores = [r for r in router.routes if r not in nuevas and
                      not any((r.path, metodo) in claves for metodo in r.methods)]
        router.routes = nuevas + anteriores
