/* Vanilla JS adaptation of the Next.js BouncingBalls component.
   Usage: include this file and call initBouncingBalls(canvas, options)
   or it will auto-init any canvas with `data-bouncing-balls` attribute.
*/
(function(){
  function initBouncingBalls(canvas, opts={}){
    if(!canvas) return;
    const ctx = canvas.getContext('2d', { alpha: true });
    if(!ctx) return;

    let W = canvas.width = window.innerWidth;
    let H = canvas.height = window.innerHeight;

    const config = Object.assign({
      numBalls: 150,
      backgroundColor: 'transparent',
      colors: null,
      opacity: 1,
      minRadius: 0.4,
      maxRadius: 2,
      speed: 0.5,
      bounceDamping: 1,
      gravity: 0,
      friction: 1,
      interactionRadius: 100,
      interactionScale: 4,
      interactive: true,
      followMouse: false,
      trailAlpha: 1,
    }, opts || {});

    function getRandomColor(){
      const colors = config.colors;
      if(colors && colors.length) return colors[Math.floor(Math.random()*colors.length)];
      return `rgba(${Math.ceil(Math.random()*255)}, ${Math.ceil(Math.random()*255)}, ${Math.ceil(Math.random()*255)}, ${config.opacity})`;
    }

    function createBall(fillColor, radius){
      return {
        fillColor,
        radius,
        x: 0, y: 0, scaleX:1, scaleY:1, rotation:0, vx:0, vy:0,
        draw(ctx){
          ctx.save();
          ctx.translate(this.x, this.y);
          ctx.scale(this.scaleX, this.scaleY);
          ctx.rotate(this.rotation);
          ctx.fillStyle = this.fillColor;
          ctx.beginPath();
          ctx.arc(0, 0, this.radius, 0, Math.PI*2);
          ctx.fill();
          ctx.restore();
        }
      };
    }

    const mouse = { x: W/2, y: H/2 };
    function handleMouseMove(e){
      const rect = canvas.getBoundingClientRect();
      mouse.x = e.clientX - rect.left;
      mouse.y = e.clientY - rect.top;
    }
    if(config.interactive) canvas.addEventListener('mousemove', handleMouseMove);

    const balls = [];
    for(let i=0;i<config.numBalls;i++){
      const ball = createBall(getRandomColor(), Math.random()*(config.maxRadius-config.minRadius)+config.minRadius);
      ball.x = Math.random()*W;
      ball.y = Math.random()*H;
      ball.vx = (Math.random()*2-1)*config.speed;
      ball.vy = (Math.random()*2-1)*config.speed;
      balls.push(ball);
    }

    function updateBall(ball){
      ball.vy += config.gravity;
      ball.vx *= config.friction;
      ball.vy *= config.friction;
      ball.x += ball.vx;
      ball.y += ball.vy;

      if(ball.x + ball.radius > W){ ball.x = W - ball.radius; ball.vx *= -config.bounceDamping; }
      else if(ball.x - ball.radius < 0){ ball.x = ball.radius; ball.vx *= -config.bounceDamping; }

      if(ball.y + ball.radius > H){ ball.y = H - ball.radius; ball.vy *= -config.bounceDamping; }
      else if(ball.y - ball.radius < 0){ ball.y = ball.radius; ball.vy *= -config.bounceDamping; }

      if(config.followMouse){
        const dx = mouse.x - ball.x; const dy = mouse.y - ball.y;
        ball.vx += dx * 0.0005;
        ball.vy += dy * 0.0005;
      }
    }

    function enlargeBalls(ball){
      if(!config.interactive) return;
      const dx = mouse.x - ball.x; const dy = mouse.y - ball.y;
      const distance = Math.sqrt(dx*dx + dy*dy);
      if(distance < config.interactionRadius){ ball.scaleX = ball.scaleY = config.interactionScale; }
      else if(distance < config.interactionRadius * 1.5){ ball.scaleX = ball.scaleY = config.interactionScale * 0.6; }
      else { ball.scaleX = ball.scaleY = 1; }
    }

    function animate(){
      requestAnimationFrame(animate);
      if(config.trailAlpha < 1){
        ctx.fillStyle = config.backgroundColor === 'transparent' ? `rgba(0,0,0,${1 - config.trailAlpha})` : config.backgroundColor;
        ctx.fillRect(0,0,W,H);
      } else {
        ctx.clearRect(0,0,W,H);
      }
      balls.forEach(b=>{ enlargeBalls(b); updateBall(b); b.draw(ctx); });
    }

    animate();

    function handleResize(){ W = canvas.width = window.innerWidth; H = canvas.height = window.innerHeight; }
    window.addEventListener('resize', handleResize);

    return {
      destroy(){
        if(config.interactive) canvas.removeEventListener('mousemove', handleMouseMove);
        window.removeEventListener('resize', handleResize);
      }
    };
  }

  // Auto-initialize canvases with data-bouncing-balls
  function autoInit(){
    const nodes = document.querySelectorAll('canvas[data-bouncing-balls]');
    nodes.forEach(node => {
      const opts = {};
      const attr = node.getAttribute('data-options');
      if(attr){ try{ Object.assign(opts, JSON.parse(attr)); } catch(e){} }
      // store instance so it can be cleaned up later if needed
      node.__bouncingInstance = initBouncingBalls(node, opts);
    });
  }

  if(document.readyState === 'complete' || document.readyState === 'interactive') setTimeout(autoInit, 0);
  else document.addEventListener('DOMContentLoaded', autoInit);

  // expose globally
  window.initBouncingBalls = initBouncingBalls;
})();
